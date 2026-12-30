// phase_printf: Pure safe Phase replacement for Apple /usr/bin/printf.
// Features:
//   - Apple /usr/bin/printf parity under LC_ALL=C:
//       printf format [arguments ...]
//       Format reuse across excess arguments, missing arguments default to "" / 0,
//       "--" option terminator, literal "-" format operand,
//       format escapes: \\ \" \' \a \b \f \n \r \t \v \0..\377 (up to 3 octal digits,
//         mod 256), trailing \, unknown \X -> X (matching Apple: \e -> e, \xHH -> xHH,
//         \c -> c in format string),
//       %b escapes: same + \0NNN (leading 0 + up to 3 octal digits) + \1..\7 (up to 3
//         octal digits), \c stops all output immediately, NUL truncates %b (and lone
//         trailing \0 emits 0x00 matching Apple),
//       conversions: %s %b %c %% %d %i %u %o %x %X %f %F %e %E %g %G,
//       flags: - + ' ' # 0 (repeated/any order), literal and * width, literal and .*
//         precision (negative * width sets - flag; negative .* precision omits precision),
//       character constants 'a and "a, whitespace/sign/0x/0X/0-octal integer parsing
//         matching Apple strtoimax/strtoumax (including overflow clamping, negative %u
//         wrap, and exact stderr/rc diagnostics),
//       pure-Phase IEEE-754 f64 parser (decimal, hex 0x..p.., inf/infinity, nan/nan(...))
//         and exact round-half-to-even Dragon4 decimal formatter (%f/%F/%e/%E/%g/%G),
//       batched 64 KiB stdout buffering with partial-write retry loop.
//   - Intentional differences:
//       --help prints usage to stdout and exits 0 (Apple rejects --help as illegal option).
//       Format syntax errors are pre-validated before emitting any stdout byte
//         (fail-closed: rc=1, stdout=0 B, exact Apple stderr message).
//       Format reuse with "%%" and excess args exits rc=1 with "missing format character"
//         without Apple FreeBSD's stray extra trailing "%" byte.
//       Bad numeric conversions match Apple stdout + stderr + rc=1.
//   - fail-closed (rc=1, stdout=0 B, NO_COLOR=1 plain-ASCII stderr) on:
//       missing format operand, invalid short/long options, invalid format specifiers,
//       missing format character, flags/width/precision on %%, and overlong args (>= 65536 B).
//   - Pure ASCII LF, 0 unsafe, 0 system()/popen(), 1 minimal extern "C" block (write),
//     0 unproven phasec verify contracts, libSystem.B.dylib only.

// ---------- Low-level byte & output helpers ----------

fn is_ascii_space(b: u8) -> bool {
  return b == 32u8 || (b >= 9u8 && b <= 13u8)
}

fn is_ascii_digit(b: u8) -> bool {
  return b >= 48u8 && b <= 57u8
}

fn is_oct_digit(b: u8) -> bool {
  return b >= 48u8 && b <= 55u8
}

fn hex_digit_val(b: u8) -> i64 {
  if b >= 48u8 && b <= 57u8 {
    return (b - 48u8) as i64
  }
  if b >= 97u8 && b <= 102u8 {
    return (b - 97u8 + 10u8) as i64
  }
  if b >= 65u8 && b <= 70u8 {
    return (b - 65u8 + 10u8) as i64
  }
  return -1i64
}

fn to_lower(b: u8) -> u8 {
  if b >= 65u8 && b <= 90u8 {
    return b + 32u8
  }
  return b
}

fn sanitize_ascii(b: u8) -> u8 {
  if b >= 32u8 && b <= 126u8 {
    return b
  }
  return 63u8
}

fn clamp_len(n: usize, cap: usize) -> usize {
  if n > cap {
    return cap
  }
  return n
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

fn out_push(outbuf: &mut [u8], pos: usize, ch: u8) -> i64
  requires pos <= outbuf.len()
{
  let mut p: usize = pos
  if p >= outbuf.len() {
    if !flush_out(outbuf, p) {
      return -1i64
    }
    p = 0usize
  }
  if p < outbuf.len() {
    outbuf[p] = ch
    return (p + 1usize) as i64
  }
  return -1i64
}

fn out_push_repeat(outbuf: &mut [u8], pos: usize, ch: u8, count: i64) -> i64
  requires pos <= outbuf.len()
{
  if count <= 0i64 {
    return pos as i64
  }
  let mut p: usize = pos
  let mut rem: i64 = count
  while rem > 0i64 {
    if p >= outbuf.len() {
      if p <= outbuf.len() {
        if !flush_out(outbuf, p) {
          return -1i64
        }
      }
      p = 0usize
    }
    let avail: usize = outbuf.len() - p
    if avail == 0usize {
      return -1i64
    }
    let mut chunk: usize = avail
    if (rem as usize) < chunk {
      chunk = rem as usize
    }
    let mut k: usize = 0usize
    while k < chunk {
      if p < outbuf.len() {
        outbuf[p] = ch
        p = p + 1usize
      }
      k = k + 1usize
    }
    rem = rem - (chunk as i64)
  }
  return p as i64
}

fn out_push_bytes(outbuf: &mut [u8], pos: usize, src: &[u8], off: usize, len: usize) -> i64
  requires pos <= outbuf.len()
  requires off <= src.len()
  requires len <= src.len() - off
{
  let mut p: usize = pos
  let mut rem: usize = len
  let mut si: usize = off
  while rem > 0usize {
    if p >= outbuf.len() {
      if p <= outbuf.len() {
        if !flush_out(outbuf, p) {
          return -1i64
        }
      }
      p = 0usize
    }
    let avail: usize = outbuf.len() - p
    if avail == 0usize {
      return -1i64
    }
    let mut chunk: usize = avail
    if rem < chunk {
      chunk = rem
    }
    let mut k: usize = 0usize
    while k < chunk {
      if p < outbuf.len() && si < src.len() {
        outbuf[p] = src[si]
        p = p + 1usize
        si = si + 1usize
      }
      k = k + 1usize
    }
    rem = rem - chunk
  }
  return p as i64
}

fn out_push_str(outbuf: &mut [u8], pos: usize, s: str) -> i64
  requires pos <= outbuf.len()
{
  let mut p: usize = pos
  let n: usize = s.len()
  let mut i: usize = 0usize
  while i < n {
    if p >= outbuf.len() {
      if p <= outbuf.len() {
        if !flush_out(outbuf, p) {
          return -1i64
        }
      }
      p = 0usize
    }
    if p < outbuf.len() {
      outbuf[p] = str_byte(s, i)
      p = p + 1usize
    }
    i = i + 1usize
  }
  return p as i64
}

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

fn emit_usage_err(errbuf: &mut [u8]) {
  let p: usize = b_push_str(errbuf, 0usize, "usage: printf format [arguments ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_illegal_opt(errbuf: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "phase_printf: illegal option -- ")
  p = b_push(errbuf, p, sanitize_ascii(bad))
  p = b_push(errbuf, p, 10u8)
  p = b_push_str(errbuf, p, "usage: printf format [arguments ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_unrec_opt(errbuf: &mut [u8], arg: &[u8], len: usize)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "phase_printf: unrecognized option '")
  write_errbuf(errbuf, p)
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
  p = b_push_str(errbuf, 0usize, "'\nusage: printf format [arguments ...]\n")
  write_errbuf(errbuf, p)
}

fn emit_bad_num_err(errbuf: &mut [u8], arg: &[u8], len: usize, msg: str)
  requires len <= arg.len()
{
  let mut p: usize = b_push_str(errbuf, 0usize, "printf: ")
  write_errbuf(errbuf, p)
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
  p = b_push_str(errbuf, 0usize, ": ")
  p = b_push_str(errbuf, p, msg)
  p = b_push(errbuf, p, 10u8)
  write_errbuf(errbuf, p)
}

fn emit_illegal_fmt(errbuf: &mut [u8], ch: u8) {
  let mut p: usize = 0usize
  p = b_push_str(errbuf, p, "printf: illegal format character ")
  p = b_push(errbuf, p, sanitize_ascii(ch))
  p = b_push(errbuf, p, 10u8)
  write_errbuf(errbuf, p)
}

fn emit_help_stdout(buf: &mut [u8]) -> bool {
  let mut p: usize = 0usize
  p = b_push_str(buf, p, "usage: printf format [arguments ...]\n")
  p = b_push_str(buf, p, "  --      end of options\n")
  p = b_push_str(buf, p, "  --help  show this help and exit\n")
  p = b_push_str(buf, p, "  specs:  %s %b %c %% %d %i %u %o %x %X %f %F %e %E %g %G\n")
  p = b_push_str(buf, p, "  flags:  - + ' ' # 0, width/*, .prec/.*\n")
  if p > buf.len() {
    return false
  }
  return write_all_fd(1i32, buf, p)
}

// ---------- Multiprecision unsigned integer (u32 limbs, little-endian) ----------

fn bi_trim(a: &[u32], len: usize) -> usize
  requires len <= a.len()
{
  let mut n: usize = len
  while n > 0usize {
    let idx: usize = n - 1usize
    if idx < a.len() {
      if a[idx] == 0u32 {
        n = n - 1usize
      } else {
        break
      }
    } else {
      break
    }
  }
  return n
}

fn bi_set_u64(a: &mut [u32], v: u64) -> usize {
  if v == 0u64 {
    return 0usize
  }
  let lo: u32 = (v & 0xFFFFFFFFu64) as u32
  let hi: u32 = (v >> 32u64) as u32
  if 0usize < a.len() {
    a[0usize] = lo
  } else {
    return 0usize
  }
  if hi == 0u32 {
    return 1usize
  }
  if 1usize < a.len() {
    a[1usize] = hi
    return 2usize
  }
  return 1usize
}

fn bi_copy(dst: &mut [u32], src: &[u32], len: usize) -> usize
  requires len <= src.len()
  requires len <= dst.len()
{
  let mut i: usize = 0usize
  while i < len {
    dst[i] = src[i]
    i = i + 1usize
  }
  return len
}

fn bi_cmp(a: &[u32], alen: usize, b: &[u32], blen: usize) -> i64
  requires alen <= a.len()
  requires blen <= b.len()
{
  let na: usize = bi_trim(a, alen)
  let nb: usize = bi_trim(b, blen)
  if na < nb {
    return -1i64
  }
  if na > nb {
    return 1i64
  }
  let mut i: usize = na
  while i > 0usize {
    i = i - 1usize
    if i < a.len() && i < b.len() {
      if a[i] < b[i] {
        return -1i64
      }
      if a[i] > b[i] {
        return 1i64
      }
    }
  }
  return 0i64
}

// a = a - b (assumes a >= b)
fn bi_sub(a: &mut [u32], alen: usize, b: &[u32], blen: usize) -> usize
  requires alen <= a.len()
  requires blen <= b.len()
{
  let mut borrow: u64 = 0u64
  let mut i: usize = 0usize
  while i < alen {
    let av: u64 = a[i] as u64
    let mut bv: u64 = 0u64
    if i < blen {
      bv = b[i] as u64
    }
    let sub: u64 = bv + borrow
    if av >= sub {
      a[i] = (av - sub) as u32
      borrow = 0u64
    } else {
      let diff: u64 = (0x100000000u64 + av) - sub
      a[i] = diff as u32
      borrow = 1u64
    }
    i = i + 1usize
  }
  return bi_trim(a, alen)
}

fn bi_mul_add_u32(a: &mut [u32], alen: usize, mul: u32, add: u32) -> usize
  requires alen <= a.len()
{
  let m: u64 = mul as u64
  let mut carry: u64 = add as u64
  let mut i: usize = 0usize
  while i < alen {
    let prod: u64 = (a[i] as u64) * m + carry
    a[i] = (prod & 0xFFFFFFFFu64) as u32
    carry = prod >> 32u64
    i = i + 1usize
  }
  let mut nlen: usize = alen
  if carry != 0u64 && nlen < a.len() {
    a[nlen] = carry as u32
    nlen = nlen + 1usize
  }
  if nlen <= a.len() {
    return bi_trim(a, nlen)
  }
  return a.len()
}

fn bi_mul_pow10(a: &mut [u32], alen: usize, exp10: i64) -> usize
  requires alen <= a.len()
{
  let mut nlen: usize = alen
  let mut rem: i64 = exp10
  while rem >= 9i64 {
    if nlen <= a.len() {
      nlen = bi_mul_add_u32(a, nlen, 1000000000u32, 0u32)
    } else {
      break
    }
    rem = rem - 9i64
  }
  if rem > 0i64 && nlen <= a.len() {
    let mut p: u32 = 1u32
    let mut k: i64 = 0i64
    while k < rem {
      p = p * 10u32
      k = k + 1i64
    }
    nlen = bi_mul_add_u32(a, nlen, p, 0u32)
  }
  return nlen
}

fn bi_shl_bits(a: &mut [u32], alen: usize, bits: usize) -> usize
  requires alen <= a.len()
{
  let n0: usize = bi_trim(a, alen)
  if n0 == 0usize || bits == 0usize {
    return n0
  }
  let words: usize = bits / 32usize
  let rem_b: u64 = (bits % 32usize) as u64
  let mut nlen: usize = n0

  if rem_b != 0u64 {
    let mut carry: u64 = 0u64
    let rshift: u64 = 32u64 - rem_b
    let mut i: usize = 0usize
    while i < nlen {
      if i < a.len() {
        let cur: u64 = a[i] as u64
        a[i] = (((cur << rem_b) | carry) & 0xFFFFFFFFu64) as u32
        carry = cur >> rshift
      }
      i = i + 1usize
    }
    if carry != 0u64 && nlen < a.len() {
      a[nlen] = carry as u32
      nlen = nlen + 1usize
    }
  }

  if words > 0usize {
    let mut dst_len: usize = nlen + words
    if dst_len > a.len() {
      dst_len = a.len()
    }
    let mut j: usize = dst_len
    while j > words {
      j = j - 1usize
      let src_i: usize = j - words
      if j < a.len() && src_i < a.len() {
        a[j] = a[src_i]
      }
    }
    let mut z: usize = 0usize
    while z < words {
      if z < a.len() {
        a[z] = 0u32
      }
      z = z + 1usize
    }
    nlen = dst_len
  }

  if nlen <= a.len() {
    return bi_trim(a, nlen)
  }
  return a.len()
}

// Computes single quotient digit q (0..9), stores num = num % den, returns new num length in out_nlen[0].
fn bi_divmod_digit(
  num: &mut [u32],
  nlen: usize,
  den: &[u32],
  dlen: usize,
  out_nlen: &mut [usize]
) -> u8
  requires nlen <= num.len()
  requires dlen <= den.len()
  requires out_nlen.len() >= 1usize
{
  let mut q: u8 = 0u8
  let mut cur: usize = nlen
  while q < 9u8 {
    if cur <= num.len() {
      if bi_cmp(num, cur, den, dlen) >= 0i64 {
        cur = bi_sub(num, cur, den, dlen)
        q = q + 1u8
      } else {
        break
      }
    } else {
      break
    }
  }
  out_nlen[0] = cur
  return q
}

// Compare 2 * a vs b without modifying a or b (uses tmp).
fn bi_cmp_2x(a: &[u32], alen: usize, b: &[u32], blen: usize, tmp: &mut [u32]) -> i64
  requires alen <= a.len()
  requires blen <= b.len()
  requires alen <= tmp.len()
{
  let mut tlen: usize = bi_copy(tmp, a, alen)
  if tlen <= tmp.len() {
    tlen = bi_shl_bits(tmp, tlen, 1usize)
  }
  if tlen <= tmp.len() {
    return bi_cmp(tmp, tlen, b, blen)
  }
  return 1i64
}

fn bi_bit_len(a: &[u32], alen: usize) -> i64
  requires alen <= a.len()
{
  let n: usize = bi_trim(a, alen)
  if n == 0usize {
    return 0i64
  }
  let top_i: usize = n - 1usize
  if top_i < a.len() {
    let top: u64 = a[top_i] as u64
    let leading: u64 = clz64(top)
    let bits_top: i64 = (64u64 - leading) as i64
    return ((top_i as i64) * 32i64) + bits_top
  }
  return 0i64
}

// ---------- Exact IEEE-754 f64 parsing ----------

fn match_ci_prefix(buf: &[u8], off: usize, len: usize, pat: str) -> bool
  requires off <= len
  requires len <= buf.len()
{
  let plen: usize = pat.len()
  if len - off < plen {
    return false
  }
  let mut i: usize = 0usize
  while i < plen {
    let bi: usize = off + i
    if bi >= buf.len() {
      return false
    }
    if to_lower(buf[bi]) != str_byte(pat, i) {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn pow10_f64_fast(e: i64) -> f64 {
  if e == 0i64 { return 1.0 }
  if e == 1i64 { return 10.0 }
  if e == 2i64 { return 100.0 }
  if e == 3i64 { return 1000.0 }
  if e == 4i64 { return 10000.0 }
  if e == 5i64 { return 100000.0 }
  if e == 6i64 { return 1000000.0 }
  if e == 7i64 { return 10000000.0 }
  if e == 8i64 { return 100000000.0 }
  if e == 9i64 { return 1000000000.0 }
  if e == 10i64 { return 10000000000.0 }
  if e == 11i64 { return 100000000000.0 }
  if e == 12i64 { return 1000000000000.0 }
  if e == 13i64 { return 10000000000000.0 }
  if e == 14i64 { return 100000000000000.0 }
  if e == 15i64 { return 1000000000000000.0 }
  if e == 16i64 { return 10000000000000000.0 }
  if e == 17i64 { return 100000000000000000.0 }
  if e == 18i64 { return 1000000000000000000.0 }
  if e == 19i64 { return 10000000000000000000.0 }
  if e == 20i64 { return 100000000000000000000.0 }
  if e == 21i64 { return 1000000000000000000000.0 }
  return 10000000000000000000000.0
}

fn make_f64_from_parts(neg: bool, exp_biased: u64, mant52: u64) -> f64 {
  let mut bits: u64 = (exp_biased << 52u64) | (mant52 & 0xFFFFFFFFFFFFFu64)
  if neg {
    bits = bits | 0x8000000000000000u64
  }
  return bitcast_u64_f64(bits)
}

fn f64_inf(neg: bool) -> f64 {
  return make_f64_from_parts(neg, 0x7FFu64, 0u64)
}

fn f64_nan() -> f64 {
  return bitcast_u64_f64(0x7FF8000000000000u64)
}

fn f64_zero(neg: bool) -> f64 {
  return make_f64_from_parts(neg, 0u64, 0u64)
}

// Convert exact (num / den) * 2^scale_e2 with sticky bit into nearest-even f64.
// out_status[0]: 0 = ok, 3 = ERANGE.
fn round_ratio_to_f64(
  neg: bool,
  num: &mut [u32],
  nlen_in: usize,
  den: &mut [u32],
  dlen_in: usize,
  scale_e2_in: i64,
  sticky: bool,
  tmp: &mut [u32],
  out_status: &mut [i64]
) -> f64
  requires nlen_in <= num.len()
  requires dlen_in <= den.len()
  requires tmp.len() >= den.len()
  requires out_status.len() >= 1usize
{
  let mut nlen: usize = clamp_len(bi_trim(num, nlen_in), num.len())
  let mut dlen: usize = clamp_len(bi_trim(den, dlen_in), den.len())
  if nlen == 0usize {
    out_status[0] = 0i64
    return f64_zero(neg)
  }

  let mut nb: i64 = 0i64
  let mut db: i64 = 0i64
  if nlen <= num.len() { nb = bi_bit_len(num, nlen) }
  if dlen <= den.len() { db = bi_bit_len(den, dlen) }
  let mut e: i64 = (nb - db) + scale_e2_in

  let rel: i64 = scale_e2_in - e
  if rel > 0i64 && nlen <= num.len() {
    nlen = clamp_len(bi_shl_bits(num, nlen, rel as usize), num.len())
  } else if rel < 0i64 && dlen <= den.len() {
    dlen = clamp_len(bi_shl_bits(den, dlen, (0i64 - rel) as usize), den.len())
  }

  // Adjust e so 1 <= num/den < 2 exactly.
  while true {
    if nlen <= num.len() && dlen <= den.len() {
      if bi_cmp(num, nlen, den, dlen) < 0i64 {
        nlen = clamp_len(bi_shl_bits(num, nlen, 1usize), num.len())
        e = e - 1i64
      } else {
        break
      }
    } else {
      break
    }
  }
  while true {
    if nlen <= num.len() && dlen <= den.len() && dlen <= tmp.len() {
      if bi_cmp_2x(den, dlen, num, nlen, tmp) <= 0i64 {
        dlen = clamp_len(bi_shl_bits(den, dlen, 1usize), den.len())
        e = e + 1i64
      } else {
        break
      }
    } else {
      break
    }
  }

  if e > 1023i64 {
    out_status[0] = 3i64
    return f64_inf(neg)
  }

  let mut prec_bits: i64 = 53i64
  let mut underflow: bool = false
  if e < -1022i64 {
    underflow = true
    prec_bits = e + 1075i64
    if prec_bits < 0i64 {
      out_status[0] = 3i64
      return f64_zero(neg)
    }
  }

  let mut q: u64 = 0u64
  let mut cur_n: usize = nlen
  if prec_bits > 0i64 {
    let mut bidx: i64 = 0i64
    while bidx < prec_bits {
      q = q << 1u64
      if cur_n <= num.len() && dlen <= den.len() {
        if bi_cmp(num, cur_n, den, dlen) >= 0i64 {
          cur_n = clamp_len(bi_sub(num, cur_n, den, dlen), num.len())
          q = q | 1u64
        }
      }
      if cur_n <= num.len() {
        cur_n = clamp_len(bi_shl_bits(num, cur_n, 1usize), num.len())
      }
      bidx = bidx + 1i64
    }
  }

  let mut round_up: bool = false
  if cur_n <= num.len() && dlen <= den.len() {
    let cmp_half: i64 = bi_cmp(num, cur_n, den, dlen)
    if prec_bits == 0i64 {
      if cmp_half > 0i64 || (cmp_half == 0i64 && sticky) {
        round_up = true
      }
    } else {
      if cmp_half > 0i64 || (cmp_half == 0i64 && (sticky || ((q & 1u64) == 1u64))) {
        round_up = true
      }
    }
  }

  let mut is_exact_zero_rem: bool = false
  if cur_n <= num.len() {
    is_exact_zero_rem = (!sticky) && (bi_trim(num, cur_n) == 0usize)
  }

  if round_up {
    q = q + 1u64
  }

  if underflow {
    if q >= (1u64 << 52u64) {
      out_status[0] = 0i64
      return make_f64_from_parts(neg, 1u64, 0u64)
    }
    if prec_bits > 0i64 && is_exact_zero_rem && !round_up {
      out_status[0] = 0i64
    } else {
      out_status[0] = 3i64
    }
    return make_f64_from_parts(neg, 0u64, q)
  }

  let mut final_e: i64 = e
  if q >= (1u64 << 53u64) {
    q = q >> 1u64
    final_e = final_e + 1i64
  }
  if final_e > 1023i64 {
    out_status[0] = 3i64
    return f64_inf(neg)
  }
  out_status[0] = 0i64
  let exp_biased: u64 = (final_e + 1023i64) as u64
  let mant52: u64 = q & 0xFFFFFFFFFFFFFu64
  return make_f64_from_parts(neg, exp_biased, mant52)
}

// Decode a strict RFC 3629 UTF-8 character literal starting at arg[1].
// Sets out_status[0] = 0 on success, or 4 on illegal/overlong/surrogate/truncated UTF-8.
fn decode_utf8_char_lit(arg: &[u8], alen: usize, out_status: &mut [i64]) -> u64
  requires alen <= arg.len()
  requires out_status.len() >= 1usize
{
  if alen < 2usize || 1usize >= arg.len() {
    out_status[0] = 0i64
    return 0u64
  }
  let b0: u8 = arg[1usize]
  if b0 < 128u8 {
    out_status[0] = 0i64
    return b0 as u64
  }
  let rem: usize = alen - 1usize
  if b0 >= 194u8 && b0 <= 223u8 {
    if rem < 2usize || 2usize >= arg.len() {
      out_status[0] = 4i64
      return 0u64
    }
    let b1: u8 = arg[2usize]
    if b1 < 128u8 || b1 > 191u8 {
      out_status[0] = 4i64
      return 0u64
    }
    out_status[0] = 0i64
    return (((b0 & 31u8) as u64) << 6u64) | ((b1 & 63u8) as u64)
  }
  if b0 >= 224u8 && b0 <= 239u8 {
    if rem < 3usize || 3usize >= arg.len() {
      out_status[0] = 4i64
      return 0u64
    }
    let b1: u8 = arg[2usize]
    let b2: u8 = arg[3usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 {
      out_status[0] = 4i64
      return 0u64
    }
    if b0 == 224u8 && b1 < 160u8 {
      out_status[0] = 4i64
      return 0u64
    }
    if b0 == 237u8 && b1 > 159u8 {
      out_status[0] = 4i64
      return 0u64
    }
    out_status[0] = 0i64
    return (((b0 & 15u8) as u64) << 12u64) | (((b1 & 63u8) as u64) << 6u64) | ((b2 & 63u8) as u64)
  }
  if b0 >= 240u8 && b0 <= 244u8 {
    if rem < 4usize || 4usize >= arg.len() {
      out_status[0] = 4i64
      return 0u64
    }
    let b1: u8 = arg[2usize]
    let b2: u8 = arg[3usize]
    let b3: u8 = arg[4usize]
    if b1 < 128u8 || b1 > 191u8 || b2 < 128u8 || b2 > 191u8 || b3 < 128u8 || b3 > 191u8 {
      out_status[0] = 4i64
      return 0u64
    }
    if b0 == 240u8 && b1 < 144u8 {
      out_status[0] = 4i64
      return 0u64
    }
    if b0 == 244u8 && b1 > 143u8 {
      out_status[0] = 4i64
      return 0u64
    }
    out_status[0] = 0i64
    return (((b0 & 7u8) as u64) << 18u64) | (((b1 & 63u8) as u64) << 12u64) | (((b2 & 63u8) as u64) << 6u64) | ((b3 & 63u8) as u64)
  }
  out_status[0] = 4i64
  return 0u64
}

// Parse float arg matching Apple strtod / getfloating.
fn parse_f64_arg(
  arg: &[u8],
  alen: usize,
  digits: &mut [u8],
  num: &mut [u32],
  den: &mut [u32],
  tmp: &mut [u32],
  out_status: &mut [i64]
) -> f64
  requires alen <= arg.len()
  requires digits.len() >= 820usize
  requires num.len() >= 160usize
  requires den.len() >= 160usize
  requires tmp.len() >= 160usize
  requires out_status.len() >= 1usize
{
  if alen == 0usize {
    out_status[0] = 1i64
    return 0.0
  }

  if 0usize < arg.len() {
    let first: u8 = arg[0usize]
    if first == 39u8 || first == 34u8 {
      let cp: u64 = decode_utf8_char_lit(arg, alen, out_status)
      if out_status[0] != 0i64 {
        return 0.0
      }
      return (cp as i64) as f64
    }
  }

  let mut i: usize = 0usize
  while i < alen {
    if i < arg.len() && is_ascii_space(arg[i]) {
      i = i + 1usize
    } else {
      break
    }
  }
  if i >= alen || i >= arg.len() {
    out_status[0] = 1i64
    return 0.0
  }

  let mut neg: bool = false
  if arg[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if arg[i] == 43u8 {
    i = i + 1usize
  }
  if i >= alen {
    out_status[0] = 1i64
    return 0.0
  }

  // INF / INFINITY
  if i <= alen && alen <= arg.len() && match_ci_prefix(arg, i, alen, "inf") {
    let i2: usize = i + 3usize
    i = i2
    if i2 <= alen && alen <= arg.len() {
      if match_ci_prefix(arg, i2, alen, "inity") {
        i = i2 + 5usize
      }
    }
    if i < alen {
      out_status[0] = 2i64
    } else {
      out_status[0] = 0i64
    }
    return f64_inf(neg)
  }

  // NAN / NAN(...)
  if i <= alen && match_ci_prefix(arg, i, alen, "nan") {
    i = i + 3usize
    if i < alen && i < arg.len() && arg[i] == 40u8 {
      let mut j: usize = i + 1usize
      let mut valid: bool = true
      while j < alen {
        if j < arg.len() {
          let c: u8 = arg[j]
          if c == 41u8 {
            break
          }
          let ok: bool = (c >= 48u8 && c <= 57u8) || (c >= 65u8 && c <= 90u8) || (c >= 97u8 && c <= 122u8) || c == 95u8
          if !ok {
            valid = false
            break
          }
          j = j + 1usize
        } else {
          valid = false
          break
        }
      }
      if valid && j < alen && j < arg.len() && arg[j] == 41u8 {
        i = j + 1usize
      }
    }
    if i < alen {
      out_status[0] = 2i64
    } else {
      out_status[0] = 0i64
    }
    return f64_nan()
  }

  // Hex float: 0x / 0X
  if i + 1usize < alen && i + 1usize < arg.len() {
    if arg[i] == 48u8 && (arg[i + 1usize] == 120u8 || arg[i + 1usize] == 88u8) {
      let mut j: usize = i + 2usize
      let mut mant: u64 = 0u64
      let mut mant_bits: i64 = 0i64
      let mut exp2_adj: i64 = 0i64
      let mut saw_digit: bool = false
      let mut saw_dot: bool = false
      let mut sticky: bool = false
      let mut any_nz: bool = false

      while j < alen && j < arg.len() {
        let ch: u8 = arg[j]
        if ch == 46u8 && !saw_dot {
          saw_dot = true
          j = j + 1usize
          continue
        }
        let hv: i64 = hex_digit_val(ch)
        if hv < 0i64 {
          break
        }
        saw_digit = true
        let mut bit_i: i64 = 3i64
        while bit_i >= 0i64 {
          let bit: u64 = ((hv >> bit_i) & 1i64) as u64
          if !any_nz {
            if bit == 1u64 {
              any_nz = true
              mant = 1u64
              mant_bits = 1i64
              if saw_dot {
                exp2_adj = exp2_adj - 1i64
              }
            } else if saw_dot {
              exp2_adj = exp2_adj - 1i64
            }
          } else {
            if mant_bits < 54i64 {
              mant = (mant << 1u64) | bit
              mant_bits = mant_bits + 1i64
              if saw_dot {
                exp2_adj = exp2_adj - 1i64
              }
            } else {
              if bit == 1u64 {
                sticky = true
              }
              if !saw_dot {
                exp2_adj = exp2_adj + 1i64
              }
            }
          }
          bit_i = bit_i - 1i64
        }
        j = j + 1usize
      }

      if !saw_digit {
        out_status[0] = 2i64
        return f64_zero(neg)
      }

      let mut pexp: i64 = 0i64
      let mut end_idx: usize = j
      if j < alen && j < arg.len() && (arg[j] == 112u8 || arg[j] == 80u8) {
        let mut k: usize = j + 1usize
        let mut eneg: bool = false
        if k < alen && k < arg.len() {
          if arg[k] == 45u8 {
            eneg = true
            k = k + 1usize
          } else if arg[k] == 43u8 {
            k = k + 1usize
          }
        }
        let mut esaw: bool = false
        while k < alen && k < arg.len() {
          if is_ascii_digit(arg[k]) {
            esaw = true
            if pexp < 1000000i64 {
              pexp = pexp * 10i64 + ((arg[k] - 48u8) as i64)
            }
            k = k + 1usize
          } else {
            break
          }
        }
        if esaw {
          if eneg {
            pexp = 0i64 - pexp
          }
          end_idx = k
        }
      }

      let mut val: f64 = f64_zero(neg)
      let mut st: i64 = 0i64
      if any_nz {
        let nlen: usize = clamp_len(bi_set_u64(num, mant), num.len())
        let dlen: usize = clamp_len(bi_set_u64(den, 1u64), den.len())
        let scale_e2: i64 = exp2_adj + pexp
        if scale_e2 > 2000i64 {
          st = 3i64
          val = f64_inf(neg)
        } else if scale_e2 < -2000i64 {
          st = 3i64
          val = f64_zero(neg)
        } else if nlen <= num.len() && dlen <= den.len() && tmp.len() >= den.len() {
          val = round_ratio_to_f64(neg, num, nlen, den, dlen, scale_e2, sticky, tmp, out_status)
          st = out_status[0]
        }
      }
      if end_idx < alen {
        out_status[0] = 2i64
      } else {
        out_status[0] = st
      }
      return val
    }
  }

  // Decimal float
  let mut j: usize = i
  let mut saw_digit: bool = false
  let mut saw_dot: bool = false
  let mut ndig: usize = 0usize
  let mut frac_digits: i64 = 0i64
  let mut dropped_int: i64 = 0i64
  let mut sticky: bool = false

  while j < alen && j < arg.len() {
    let ch: u8 = arg[j]
    if ch == 46u8 && !saw_dot {
      saw_dot = true
      j = j + 1usize
      continue
    }
    if !is_ascii_digit(ch) {
      break
    }
    saw_digit = true
    if ch == 48u8 && ndig == 0usize {
      if saw_dot {
        frac_digits = frac_digits + 1i64
      }
      j = j + 1usize
      continue
    }
    if ndig < 800usize {
      if ndig < digits.len() {
        digits[ndig] = ch - 48u8
      }
      ndig = ndig + 1usize
      if saw_dot {
        frac_digits = frac_digits + 1i64
      }
    } else {
      if ch != 48u8 {
        sticky = true
      }
      if !saw_dot {
        dropped_int = dropped_int + 1i64
      }
    }
    j = j + 1usize
  }

  if !saw_digit {
    out_status[0] = 1i64
    return 0.0
  }

  while ndig > 0usize {
    let li: usize = ndig - 1usize
    if li < digits.len() {
      if digits[li] == 0u8 {
        ndig = ndig - 1usize
        frac_digits = frac_digits - 1i64
      } else {
        break
      }
    } else {
      break
    }
  }

  let mut dexp: i64 = 0i64
  let mut end_idx: usize = j
  if j < alen && j < arg.len() && (arg[j] == 101u8 || arg[j] == 69u8) {
    let mut k: usize = j + 1usize
    let mut eneg: bool = false
    if k < alen && k < arg.len() {
      if arg[k] == 45u8 {
        eneg = true
        k = k + 1usize
      } else if arg[k] == 43u8 {
        k = k + 1usize
      }
    }
    let mut esaw: bool = false
    while k < alen && k < arg.len() {
      if is_ascii_digit(arg[k]) {
        esaw = true
        if dexp < 1000000i64 {
          dexp = dexp * 10i64 + ((arg[k] - 48u8) as i64)
        }
        k = k + 1usize
      } else {
        break
      }
    }
    if esaw {
      if eneg {
        dexp = 0i64 - dexp
      }
      end_idx = k
    }
  }

  let mut val: f64 = f64_zero(neg)
  let mut st: i64 = 0i64
  if ndig > 0usize {
    let exp10: i64 = (dexp + dropped_int) - frac_digits
    let max_exp10: i64 = exp10 + (ndig as i64) - 1i64
    if max_exp10 > 309i64 {
      st = 3i64
      val = f64_inf(neg)
    } else if max_exp10 < -326i64 {
      st = 3i64
      val = f64_zero(neg)
    } else if !sticky && ndig <= 15usize && exp10 >= -22i64 && exp10 <= 22i64 {
      let mut acc: u64 = 0u64
      let mut di: usize = 0usize
      while di < ndig {
        if di < digits.len() {
          acc = acc * 10u64 + (digits[di] as u64)
        }
        di = di + 1usize
      }
      let fv: f64 = (acc as i64) as f64
      if exp10 >= 0i64 {
        val = fv * pow10_f64_fast(exp10)
      } else {
        val = fv / pow10_f64_fast(0i64 - exp10)
      }
      if neg {
        val = 0.0 - val
      }
      st = 0i64
    } else {
      let mut nlen: usize = 0usize
      let mut di: usize = 0usize
      while di < ndig {
        if di < digits.len() && nlen <= num.len() {
          nlen = clamp_len(bi_mul_add_u32(num, nlen, 10u32, digits[di] as u32), num.len())
        }
        di = di + 1usize
      }
      let mut dlen: usize = clamp_len(bi_set_u64(den, 1u64), den.len())
      if exp10 > 0i64 && nlen <= num.len() {
        nlen = clamp_len(bi_mul_pow10(num, nlen, exp10), num.len())
      } else if exp10 < 0i64 && dlen <= den.len() {
        dlen = clamp_len(bi_mul_pow10(den, dlen, 0i64 - exp10), den.len())
      }
      if nlen <= num.len() && dlen <= den.len() && tmp.len() >= den.len() {
        val = round_ratio_to_f64(neg, num, nlen, den, dlen, 0i64, sticky, tmp, out_status)
        st = out_status[0]
      }
    }
  }

  if end_idx < alen {
    out_status[0] = 2i64
  } else {
    out_status[0] = st
  }
  return val
}

// ---------- Exact IEEE-754 f64 decimal formatting (Dragon4) ----------

fn dec_round_up(dig: &mut [u8], ndig: usize) -> bool
  requires ndig <= dig.len()
{
  let mut i: usize = ndig
  while i > 0usize {
    i = i - 1usize
    if i < dig.len() {
      if dig[i] < 9u8 {
        dig[i] = dig[i] + 1u8
        return false
      }
      dig[i] = 0u8
    }
  }
  return true
}

fn f64_to_mant_e2(bits: u64, out_e2: &mut [i64]) -> u64
  requires out_e2.len() >= 1usize
{
  let exp_raw: u64 = (bits >> 52u64) & 0x7FFu64
  let frac: u64 = bits & 0xFFFFFFFFFFFFFu64
  if exp_raw == 0u64 {
    out_e2[0] = -1074i64
    return frac
  }
  out_e2[0] = (exp_raw as i64) - 1023i64 - 52i64
  return (1u64 << 52u64) | frac
}

fn emit_float_spec(
  outbuf: &mut [u8],
  pos_in: usize,
  val: f64,
  spec: u8,
  flag_minus: bool,
  flag_plus: bool,
  flag_space: bool,
  flag_hash: bool,
  flag_zero: bool,
  width: i64,
  has_prec: bool,
  prec_in: i64,
  dig: &mut [u8],
  num: &mut [u32],
  den: &mut [u32],
  tmp: &mut [u32],
  i64_s: &mut [i64],
  usize_s: &mut [usize]
) -> i64
  requires pos_in <= outbuf.len()
  requires dig.len() >= 65536usize
  requires num.len() >= 160usize
  requires den.len() >= 160usize
  requires tmp.len() >= 160usize
  requires i64_s.len() >= 1usize
  requires usize_s.len() >= 1usize
{
  let mut pos: usize = pos_in
  let bits: u64 = bitcast_f64_u64(val)
  let neg: bool = (bits >> 63u64) != 0u64
  let exp_raw: u64 = (bits >> 52u64) & 0x7FFu64
  let frac: u64 = bits & 0xFFFFFFFFFFFFFu64
  let upper: bool = spec == 70u8 || spec == 69u8 || spec == 71u8

  if exp_raw == 0x7FFu64 {
    let mut body_len: i64 = 3i64
    let is_nan: bool = frac != 0u64
    let mut sign_ch: u8 = 0u8
    if !is_nan {
      if neg {
        sign_ch = 45u8
        body_len = 4i64
      } else if flag_plus {
        sign_ch = 43u8
        body_len = 4i64
      } else if flag_space {
        sign_ch = 32u8
        body_len = 4i64
      }
    }
    let pad: i64 = width - body_len
    if !flag_minus && pad > 0i64 && pos <= outbuf.len() {
      let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
      if np < 0i64 { return -1i64 }
      pos = clamp_len(np as usize, outbuf.len())
    }
    if sign_ch != 0u8 && pos <= outbuf.len() {
      let np: i64 = out_push(outbuf, pos, sign_ch)
      if np < 0i64 { return -1i64 }
      pos = clamp_len(np as usize, outbuf.len())
    }
    let mut s: str = "inf"
    if is_nan {
      if upper { s = "NAN" } else { s = "nan" }
    } else {
      if upper { s = "INF" } else { s = "inf" }
    }
    if pos <= outbuf.len() {
      let np: i64 = out_push_str(outbuf, pos, s)
      if np < 0i64 { return -1i64 }
      pos = clamp_len(np as usize, outbuf.len())
    }
    if flag_minus && pad > 0i64 && pos <= outbuf.len() {
      let np2: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
      if np2 < 0i64 { return -1i64 }
      pos = clamp_len(np2 as usize, outbuf.len())
    }
    return pos as i64
  }

  let mut sign_ch: u8 = 0u8
  if neg {
    sign_ch = 45u8
  } else if flag_plus {
    sign_ch = 43u8
  } else if flag_space {
    sign_ch = 32u8
  }
  let mut sign_len: i64 = 0i64
  if sign_ch != 0u8 {
    sign_len = 1i64
  }

  let mut prec: i64 = 6i64
  if has_prec {
    prec = prec_in
  }
  if prec < 0i64 {
    prec = 0i64
  }
  if prec > 60000i64 {
    prec = 60000i64
  }

  let is_f: bool = spec == 102u8 || spec == 70u8
  let is_e: bool = spec == 101u8 || spec == 69u8
  let is_g: bool = spec == 103u8 || spec == 71u8
  let mut use_e: bool = is_e
  let mut strip_tz: bool = false
  let mut g_prec: i64 = prec
  if is_g {
    if g_prec == 0i64 {
      g_prec = 1i64
    }
    if !flag_hash {
      strip_tz = true
    }
  }

  let is_zero: bool = exp_raw == 0u64 && frac == 0u64
  let mut dec_exp: i64 = 0i64
  let mut ndig: usize = 0usize

  if is_zero {
    if is_g {
      use_e = false
      if strip_tz {
        prec = 0i64
      } else {
        prec = g_prec - 1i64
      }
    }
    dig[0] = 0u8
    ndig = 1usize
    dec_exp = 0i64
  } else {
    let mant: u64 = f64_to_mant_e2(bits, i64_s)
    let e2: i64 = i64_s[0]
    let msb: i64 = e2 + ((63u64 - clz64(mant)) as i64)
    let mut est_e10: i64 = (msb * 1292913986i64) / 4294967296i64
    if msb < 0i64 {
      est_e10 = est_e10 - 1i64
    }

    let mut nlen: usize = clamp_len(bi_set_u64(num, mant), num.len())
    let mut dlen: usize = clamp_len(bi_set_u64(den, 1u64), den.len())
    if e2 > 0i64 && nlen <= num.len() {
      nlen = clamp_len(bi_shl_bits(num, nlen, e2 as usize), num.len())
    } else if e2 < 0i64 && dlen <= den.len() {
      dlen = clamp_len(bi_shl_bits(den, dlen, (0i64 - e2) as usize), den.len())
    }
    if est_e10 > 0i64 && dlen <= den.len() {
      dlen = clamp_len(bi_mul_pow10(den, dlen, est_e10), den.len())
    } else if est_e10 < 0i64 && nlen <= num.len() {
      nlen = clamp_len(bi_mul_pow10(num, nlen, 0i64 - est_e10), num.len())
    }

    while true {
      if nlen <= num.len() && dlen <= den.len() {
        if bi_cmp(num, nlen, den, dlen) < 0i64 {
          nlen = clamp_len(bi_mul_add_u32(num, nlen, 10u32, 0u32), num.len())
          est_e10 = est_e10 - 1i64
        } else {
          break
        }
      } else {
        break
      }
    }
    while true {
      if nlen <= num.len() && dlen <= den.len() && dlen <= tmp.len() {
        let mut tlen: usize = clamp_len(bi_copy(tmp, den, dlen), tmp.len())
        if tlen <= tmp.len() {
          tlen = clamp_len(bi_mul_add_u32(tmp, tlen, 10u32, 0u32), tmp.len())
        }
        let mut ge10: bool = false
        if tlen <= tmp.len() {
          if bi_cmp(num, nlen, tmp, tlen) >= 0i64 {
            ge10 = true
          }
        }
        if ge10 {
          if tlen <= den.len() && tlen <= tmp.len() {
            dlen = clamp_len(bi_copy(den, tmp, tlen), den.len())
          } else {
            break
          }
          est_e10 = est_e10 + 1i64
        } else {
          break
        }
      } else {
        break
      }
    }
    dec_exp = est_e10

    let mut want_sig: i64 = 0i64
    let mut tiny_f: bool = false
    if is_g {
      want_sig = g_prec
    } else if is_e {
      want_sig = prec + 1i64
    } else {
      want_sig = dec_exp + 1i64 + prec
      if want_sig < 0i64 {
        dig[0] = 0u8
        ndig = 1usize
        dec_exp = 0i64
        tiny_f = true
      } else if want_sig == 0i64 {
        if dlen <= den.len() && dlen <= tmp.len() && nlen <= num.len() {
          let mut tlen: usize = clamp_len(bi_copy(tmp, den, dlen), tmp.len())
          if tlen <= tmp.len() {
            tlen = clamp_len(bi_mul_add_u32(tmp, tlen, 5u32, 0u32), tmp.len())
          }
          let mut gt_half: bool = false
          if tlen <= tmp.len() {
            if bi_cmp(num, nlen, tmp, tlen) > 0i64 {
              gt_half = true
            }
          }
          if gt_half {
            dig[0] = 1u8
            ndig = 1usize
            dec_exp = 0i64 - prec
          } else {
            dig[0] = 0u8
            ndig = 1usize
            dec_exp = 0i64
          }
        }
        tiny_f = true
      }
    }

    if !tiny_f {
      if want_sig > 60400i64 {
        want_sig = 60400i64
      }
      let mut di: i64 = 0i64
      while di < want_sig {
        let mut q: u8 = 0u8
        if nlen <= num.len() && dlen <= den.len() {
          q = bi_divmod_digit(num, nlen, den, dlen, usize_s)
          nlen = clamp_len(usize_s[0], num.len())
        }
        if nlen <= num.len() {
          nlen = clamp_len(bi_mul_add_u32(num, nlen, 10u32, 0u32), num.len())
        }
        let du: usize = di as usize
        if du < dig.len() {
          dig[du] = q
        }
        di = di + 1i64
      }
      ndig = clamp_len(want_sig as usize, dig.len())

      if dlen <= den.len() && dlen <= tmp.len() && nlen <= num.len() {
        let mut tlen: usize = clamp_len(bi_copy(tmp, den, dlen), tmp.len())
        if tlen <= tmp.len() {
          tlen = clamp_len(bi_mul_add_u32(tmp, tlen, 5u32, 0u32), tmp.len())
        }
        let mut cmp_h: i64 = -1i64
        if tlen <= tmp.len() {
          cmp_h = bi_cmp(num, nlen, tmp, tlen)
        }
        let mut last_odd: bool = false
        if ndig > 0usize {
          let li: usize = ndig - 1usize
          if li < dig.len() {
            last_odd = (dig[li] & 1u8) == 1u8
          }
        }
        if cmp_h > 0i64 || (cmp_h == 0i64 && last_odd) {
          let mut overflowed: bool = false
          if ndig <= dig.len() {
            overflowed = dec_round_up(dig, ndig)
          }
          if overflowed {
            dig[0] = 1u8
            let mut zi: usize = 1usize
            while zi < ndig {
              if zi < dig.len() {
                dig[zi] = 0u8
              }
              zi = zi + 1usize
            }
            dec_exp = dec_exp + 1i64
            if is_f && ndig < dig.len() {
              dig[ndig] = 0u8
              ndig = ndig + 1usize
            }
          }
        }
      }

      if is_g {
        if dec_exp < -4i64 || dec_exp >= g_prec {
          use_e = true
          prec = g_prec - 1i64
        } else {
          use_e = false
          prec = g_prec - 1i64 - dec_exp
        }
        if strip_tz {
          while ndig > 1usize {
            let li: usize = ndig - 1usize
            if li < dig.len() && dig[li] == 0u8 {
              ndig = ndig - 1usize
            } else {
              break
            }
          }
        }
      }
    }
  }

  let mut body_len: i64 = 0i64
  let mut exp_digits_len: i64 = 0i64
  let mut exp_abs: i64 = 0i64
  let mut exp_neg: bool = false

  if use_e {
    exp_abs = dec_exp
    if exp_abs < 0i64 {
      exp_neg = true
      exp_abs = 0i64 - exp_abs
    }
    if exp_abs >= 100i64 {
      exp_digits_len = 3i64
    } else {
      exp_digits_len = 2i64
    }
    let mut frac_len: i64 = prec
    if strip_tz {
      if ndig > 1usize {
        frac_len = (ndig as i64) - 1i64
      } else {
        frac_len = 0i64
      }
    }
    let mut dot_len: i64 = 0i64
    if frac_len > 0i64 || flag_hash {
      dot_len = 1i64
    }
    body_len = 1i64 + dot_len + frac_len + 2i64 + exp_digits_len
  } else {
    let mut eff_frac: i64 = prec
    if strip_tz {
      let last_pos: i64 = (ndig as i64) - 1i64 - dec_exp
      if last_pos < 0i64 {
        eff_frac = 0i64
      } else if last_pos < eff_frac {
        eff_frac = last_pos
      }
    }
    let mut int_len: i64 = 1i64
    if dec_exp >= 0i64 {
      int_len = dec_exp + 1i64
    }
    let mut dot_len: i64 = 0i64
    if eff_frac > 0i64 || flag_hash {
      dot_len = 1i64
    }
    body_len = int_len + dot_len + eff_frac
    prec = eff_frac
  }

  let total_len: i64 = sign_len + body_len
  let pad: i64 = width - total_len
  let pad_zero: bool = flag_zero && !flag_minus

  if !flag_minus && !pad_zero && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if sign_ch != 0u8 && pos <= outbuf.len() {
    let np: i64 = out_push(outbuf, pos, sign_ch)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if !flag_minus && pad_zero && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 48u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }

  if use_e {
    let mut d0: u8 = 48u8
    if ndig > 0usize {
      d0 = dig[0] + 48u8
    }
    if pos <= outbuf.len() {
      let np0: i64 = out_push(outbuf, pos, d0)
      if np0 < 0i64 { return -1i64 }
      pos = clamp_len(np0 as usize, outbuf.len())
    }
    let mut frac_len: i64 = prec
    if strip_tz {
      if ndig > 1usize {
        frac_len = (ndig as i64) - 1i64
      } else {
        frac_len = 0i64
      }
    }
    if (frac_len > 0i64 || flag_hash) && pos <= outbuf.len() {
      let npd: i64 = out_push(outbuf, pos, 46u8)
      if npd < 0i64 { return -1i64 }
      pos = clamp_len(npd as usize, outbuf.len())
    }
    let mut fi: i64 = 0i64
    while fi < frac_len {
      let si: usize = (fi + 1i64) as usize
      let mut ch: u8 = 48u8
      if si < ndig && si < dig.len() {
        ch = dig[si] + 48u8
      }
      if pos <= outbuf.len() {
        let npf: i64 = out_push(outbuf, pos, ch)
        if npf < 0i64 { return -1i64 }
        pos = clamp_len(npf as usize, outbuf.len())
      }
      fi = fi + 1i64
    }
    let ech: u8 = if upper { 69u8 } else { 101u8 }
    let esign: u8 = if exp_neg { 45u8 } else { 43u8 }
    if pos <= outbuf.len() {
      let npe: i64 = out_push(outbuf, pos, ech)
      if npe < 0i64 { return -1i64 }
      pos = clamp_len(npe as usize, outbuf.len())
    }
    if pos <= outbuf.len() {
      let nps: i64 = out_push(outbuf, pos, esign)
      if nps < 0i64 { return -1i64 }
      pos = clamp_len(nps as usize, outbuf.len())
    }
    if exp_abs >= 100i64 && pos <= outbuf.len() {
      let d_h: u8 = ((exp_abs / 100i64) as u8) + 48u8
      let np1: i64 = out_push(outbuf, pos, d_h)
      if np1 < 0i64 { return -1i64 }
      pos = clamp_len(np1 as usize, outbuf.len())
    }
    let d_t: u8 = (((exp_abs / 10i64) % 10i64) as u8) + 48u8
    let d_o: u8 = ((exp_abs % 10i64) as u8) + 48u8
    if pos <= outbuf.len() {
      let np2: i64 = out_push(outbuf, pos, d_t)
      if np2 < 0i64 { return -1i64 }
      pos = clamp_len(np2 as usize, outbuf.len())
    }
    if pos <= outbuf.len() {
      let np3: i64 = out_push(outbuf, pos, d_o)
      if np3 < 0i64 { return -1i64 }
      pos = clamp_len(np3 as usize, outbuf.len())
    }
  } else {
    if dec_exp >= 0i64 {
      let int_len: i64 = dec_exp + 1i64
      let mut ii: i64 = 0i64
      while ii < int_len {
        let mut ch: u8 = 48u8
        let iu: usize = ii as usize
        if iu < ndig && iu < dig.len() {
          ch = dig[iu] + 48u8
        }
        if pos <= outbuf.len() {
          let npi: i64 = out_push(outbuf, pos, ch)
          if npi < 0i64 { return -1i64 }
          pos = clamp_len(npi as usize, outbuf.len())
        }
        ii = ii + 1i64
      }
      if (prec > 0i64 || flag_hash) && pos <= outbuf.len() {
        let npd: i64 = out_push(outbuf, pos, 46u8)
        if npd < 0i64 { return -1i64 }
        pos = clamp_len(npd as usize, outbuf.len())
      }
      let mut fi: i64 = 0i64
      while fi < prec {
        let si: i64 = int_len + fi
        let mut ch: u8 = 48u8
        if si >= 0i64 {
          let su: usize = si as usize
          if su < ndig && su < dig.len() {
            ch = dig[su] + 48u8
          }
        }
        if pos <= outbuf.len() {
          let npf: i64 = out_push(outbuf, pos, ch)
          if npf < 0i64 { return -1i64 }
          pos = clamp_len(npf as usize, outbuf.len())
        }
        fi = fi + 1i64
      }
    } else {
      if pos <= outbuf.len() {
        let np0: i64 = out_push(outbuf, pos, 48u8)
        if np0 < 0i64 { return -1i64 }
        pos = clamp_len(np0 as usize, outbuf.len())
      }
      if (prec > 0i64 || flag_hash) && pos <= outbuf.len() {
        let npd: i64 = out_push(outbuf, pos, 46u8)
        if npd < 0i64 { return -1i64 }
        pos = clamp_len(npd as usize, outbuf.len())
      }
      let lead_z: i64 = (0i64 - dec_exp) - 1i64
      let mut fi: i64 = 0i64
      while fi < prec {
        let mut ch: u8 = 48u8
        if fi >= lead_z {
          let si: i64 = fi - lead_z
          if si >= 0i64 {
            let su: usize = si as usize
            if su < ndig && su < dig.len() {
              ch = dig[su] + 48u8
            }
          }
        }
        if pos <= outbuf.len() {
          let npf: i64 = out_push(outbuf, pos, ch)
          if npf < 0i64 { return -1i64 }
          pos = clamp_len(npf as usize, outbuf.len())
        }
        fi = fi + 1i64
      }
    }
  }

  if flag_minus && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  return pos as i64
}

// ---------- Integer parsing & formatting (Apple strtoimax / strtoumax) ----------

fn parse_i64_arg(arg: &[u8], alen: usize, out_status: &mut [i64]) -> i64
  requires alen <= arg.len()
  requires out_status.len() >= 1usize
{
  if alen == 0usize {
    out_status[0] = 1i64
    return 0i64
  }
  if 0usize < arg.len() {
    let f: u8 = arg[0usize]
    if f == 39u8 || f == 34u8 {
      let cp: u64 = decode_utf8_char_lit(arg, alen, out_status)
      if out_status[0] != 0i64 {
        return 0i64
      }
      return cp as i64
    }
  }

  let mut i: usize = 0usize
  while i < alen {
    if i < arg.len() && is_ascii_space(arg[i]) {
      i = i + 1usize
    } else {
      break
    }
  }
  if i >= alen || i >= arg.len() {
    out_status[0] = 1i64
    return 0i64
  }

  let mut neg: bool = false
  if arg[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if arg[i] == 43u8 {
    i = i + 1usize
  }
  if i >= alen || i >= arg.len() {
    out_status[0] = 1i64
    return 0i64
  }

  let mut base: u64 = 10u64
  let mut saw_any: bool = false
  if arg[i] == 48u8 {
    if i + 1usize < alen && i + 1usize < arg.len() {
      let c1: u8 = arg[i + 1usize]
      if c1 == 120u8 || c1 == 88u8 {
        if i + 2usize < alen && i + 2usize < arg.len() && hex_digit_val(arg[i + 2usize]) >= 0i64 {
          base = 16u64
          i = i + 2usize
        } else {
          out_status[0] = 2i64
          return 0i64
        }
      } else {
        base = 8u64
      }
    } else {
      base = 8u64
    }
  }

  let limit: u64 = if neg { 9223372036854775808u64 } else { 9223372036854775807u64 }
  let cutoff: u64 = limit / base
  let cutlim: u64 = limit % base

  let mut acc: u64 = 0u64
  let mut overflow: bool = false
  while i < alen {
    if i >= arg.len() {
      break
    }
    let ch: u8 = arg[i]
    let mut dv: i64 = -1i64
    if base == 16u64 {
      dv = hex_digit_val(ch)
    } else if base == 8u64 {
      if is_oct_digit(ch) {
        dv = (ch - 48u8) as i64
      }
    } else {
      if is_ascii_digit(ch) {
        dv = (ch - 48u8) as i64
      }
    }
    if dv < 0i64 {
      break
    }
    saw_any = true
    let d: u64 = dv as u64
    if overflow || acc > cutoff || (acc == cutoff && d > cutlim) {
      overflow = true
    } else {
      acc = acc * base + d
    }
    i = i + 1usize
  }

  if !saw_any {
    out_status[0] = 1i64
    return 0i64
  }
  if overflow {
    out_status[0] = 3i64
    if neg {
      return -9223372036854775807i64 - 1i64
    }
    return 9223372036854775807i64
  }
  if i < alen {
    out_status[0] = 2i64
  } else {
    out_status[0] = 0i64
  }
  if neg {
    if acc == 9223372036854775808u64 {
      return -9223372036854775807i64 - 1i64
    }
    return 0i64 - (acc as i64)
  }
  return acc as i64
}

fn parse_u64_arg(arg: &[u8], alen: usize, out_status: &mut [i64]) -> u64
  requires alen <= arg.len()
  requires out_status.len() >= 1usize
{
  if alen == 0usize {
    out_status[0] = 1i64
    return 0u64
  }
  if 0usize < arg.len() {
    let f: u8 = arg[0usize]
    if f == 39u8 || f == 34u8 {
      return decode_utf8_char_lit(arg, alen, out_status)
    }
  }

  let mut i: usize = 0usize
  while i < alen {
    if i < arg.len() && is_ascii_space(arg[i]) {
      i = i + 1usize
    } else {
      break
    }
  }
  if i >= alen || i >= arg.len() {
    out_status[0] = 1i64
    return 0u64
  }

  let mut neg: bool = false
  if arg[i] == 45u8 {
    neg = true
    i = i + 1usize
  } else if arg[i] == 43u8 {
    i = i + 1usize
  }
  if i >= alen || i >= arg.len() {
    out_status[0] = 1i64
    return 0u64
  }

  let mut base: u64 = 10u64
  let mut saw_any: bool = false
  if arg[i] == 48u8 {
    if i + 1usize < alen && i + 1usize < arg.len() {
      let c1: u8 = arg[i + 1usize]
      if c1 == 120u8 || c1 == 88u8 {
        if i + 2usize < alen && i + 2usize < arg.len() && hex_digit_val(arg[i + 2usize]) >= 0i64 {
          base = 16u64
          i = i + 2usize
        } else {
          out_status[0] = 2i64
          return 0u64
        }
      } else {
        base = 8u64
      }
    } else {
      base = 8u64
    }
  }

  let limit: u64 = 18446744073709551615u64
  let cutoff: u64 = limit / base
  let cutlim: u64 = limit % base

  let mut acc: u64 = 0u64
  let mut overflow: bool = false
  while i < alen {
    if i >= arg.len() {
      break
    }
    let ch: u8 = arg[i]
    let mut dv: i64 = -1i64
    if base == 16u64 {
      dv = hex_digit_val(ch)
    } else if base == 8u64 {
      if is_oct_digit(ch) {
        dv = (ch - 48u8) as i64
      }
    } else {
      if is_ascii_digit(ch) {
        dv = (ch - 48u8) as i64
      }
    }
    if dv < 0i64 {
      break
    }
    saw_any = true
    let d: u64 = dv as u64
    if overflow || acc > cutoff || (acc == cutoff && d > cutlim) {
      overflow = true
    } else {
      acc = acc * base + d
    }
    i = i + 1usize
  }

  if !saw_any {
    out_status[0] = 1i64
    return 0u64
  }
  if overflow {
    out_status[0] = 3i64
    return 18446744073709551615u64
  }
  if i < alen {
    out_status[0] = 2i64
  } else {
    out_status[0] = 0i64
  }
  if neg {
    return 0u64 - acc
  }
  return acc
}

fn emit_int_spec(
  outbuf: &mut [u8],
  pos_in: usize,
  val_u: u64,
  is_neg: bool,
  spec: u8,
  flag_minus: bool,
  flag_plus: bool,
  flag_space: bool,
  flag_hash: bool,
  flag_zero: bool,
  width: i64,
  has_prec: bool,
  prec_in: i64,
  numbuf: &mut [u8]
) -> i64
  requires pos_in <= outbuf.len()
  requires numbuf.len() >= 32usize
{
  let mut pos: usize = pos_in
  let is_signed: bool = spec == 100u8 || spec == 105u8
  let mut base: u64 = 10u64
  let mut upper: bool = false
  if spec == 111u8 {
    base = 8u64
  } else if spec == 120u8 {
    base = 16u64
  } else if spec == 88u8 {
    base = 16u64
    upper = true
  }

  let mut dlen: usize = 0usize
  let mut v: u64 = val_u
  if v == 0u64 {
    if !(has_prec && prec_in == 0i64) {
      numbuf[0] = 48u8
      dlen = 1usize
    }
  } else {
    while v > 0u64 && dlen < 32usize {
      let rem: u8 = (v % base) as u8
      if rem < 10u8 {
        numbuf[dlen] = rem + 48u8
      } else if upper {
        numbuf[dlen] = (rem - 10u8) + 65u8
      } else {
        numbuf[dlen] = (rem - 10u8) + 97u8
      }
      dlen = dlen + 1usize
      v = v / base
    }
  }

  let mut pfx_len: i64 = 0i64
  let mut pfx0: u8 = 0u8
  let mut pfx1: u8 = 0u8
  if is_signed {
    if is_neg {
      pfx0 = 45u8
      pfx_len = 1i64
    } else if flag_plus {
      pfx0 = 43u8
      pfx_len = 1i64
    } else if flag_space {
      pfx0 = 32u8
      pfx_len = 1i64
    }
  } else if flag_hash {
    if spec == 111u8 {
      let prec_gt_d: bool = has_prec && prec_in > (dlen as i64)
      let mut top_is_zero: bool = false
      if dlen > 0usize {
        let li: usize = dlen - 1usize
        if li < numbuf.len() && numbuf[li] == 48u8 {
          top_is_zero = true
        }
      }
      if !prec_gt_d && !top_is_zero {
        pfx0 = 48u8
        pfx_len = 1i64
      }
    } else if (spec == 120u8 || spec == 88u8) && val_u != 0u64 {
      pfx0 = 48u8
      if upper { pfx1 = 88u8 } else { pfx1 = 120u8 }
      pfx_len = 2i64
    }
  }

  let mut prec_zeros: i64 = 0i64
  if has_prec && prec_in > (dlen as i64) {
    prec_zeros = prec_in - (dlen as i64)
  }

  let content_len: i64 = pfx_len + prec_zeros + (dlen as i64)
  let pad: i64 = width - content_len
  let use_zero_pad: bool = flag_zero && !flag_minus && !has_prec

  if !flag_minus && !use_zero_pad && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if pfx_len >= 1i64 && pos <= outbuf.len() {
    let np: i64 = out_push(outbuf, pos, pfx0)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if pfx_len == 2i64 && pos <= outbuf.len() {
    let np: i64 = out_push(outbuf, pos, pfx1)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if !flag_minus && use_zero_pad && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 48u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if prec_zeros > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 48u8, prec_zeros)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  let mut k: usize = dlen
  while k > 0usize {
    k = k - 1usize
    if k < 32usize && pos <= outbuf.len() {
      let np: i64 = out_push(outbuf, pos, numbuf[k])
      if np < 0i64 { return -1i64 }
      pos = clamp_len(np as usize, outbuf.len())
    }
  }
  if flag_minus && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  return pos as i64
}

// ---------- Escape decoding (format string and %b) ----------

fn decode_escape(
  src: &[u8],
  slen: usize,
  idx: usize,
  is_b: bool,
  out_byte: &mut [u8],
  out_stop: &mut [u8]
) -> usize
  requires slen <= src.len()
  requires idx < slen
  requires out_byte.len() >= 1usize
  requires out_stop.len() >= 1usize
{
  out_stop[0] = 0u8
  let next: usize = idx + 1usize
  if next >= slen {
    out_byte[0] = 92u8
    return slen
  }
  let c: u8 = src[next]
  if c == 97u8 { out_byte[0] = 7u8; return next + 1usize }
  if c == 98u8 { out_byte[0] = 8u8; return next + 1usize }
  if c == 102u8 { out_byte[0] = 12u8; return next + 1usize }
  if c == 110u8 { out_byte[0] = 10u8; return next + 1usize }
  if c == 114u8 { out_byte[0] = 13u8; return next + 1usize }
  if c == 116u8 { out_byte[0] = 9u8; return next + 1usize }
  if c == 118u8 { out_byte[0] = 11u8; return next + 1usize }
  if c == 92u8 { out_byte[0] = 92u8; return next + 1usize }
  if c == 34u8 { out_byte[0] = 34u8; return next + 1usize }
  if c == 39u8 { out_byte[0] = 39u8; return next + 1usize }
  if is_b && c == 99u8 {
    out_byte[0] = 0u8
    out_stop[0] = 1u8
    return next + 1usize
  }
  if is_oct_digit(c) {
    let mut val: u64 = 0u64
    let mut j: usize = next
    let mut count: usize = 0usize
    if is_b && c == 48u8 {
      j = next + 1usize
    }
    while j < slen && count < 3usize {
      if j < src.len() && is_oct_digit(src[j]) {
        val = (val << 3u64) + ((src[j] - 48u8) as u64)
        j = j + 1usize
        count = count + 1usize
      } else {
        break
      }
    }
    out_byte[0] = (val & 0xFFu64) as u8
    return j
  }
  out_byte[0] = c
  return next + 1usize
}

fn emit_padded_bytes(
  outbuf: &mut [u8],
  pos_in: usize,
  data: &[u8],
  dlen: usize,
  flag_minus: bool,
  flag_zero: bool,
  width: i64
) -> i64
  requires pos_in <= outbuf.len()
  requires dlen <= data.len()
{
  let mut pos: usize = pos_in
  let pad: i64 = width - (dlen as i64)
  if !flag_minus && pad > 0i64 && pos <= outbuf.len() {
    let pch: u8 = if flag_zero { 48u8 } else { 32u8 }
    let np: i64 = out_push_repeat(outbuf, pos, pch, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if dlen > 0usize && pos <= outbuf.len() {
    let np: i64 = out_push_bytes(outbuf, pos, data, 0usize, dlen)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  if flag_minus && pad > 0i64 && pos <= outbuf.len() {
    let np: i64 = out_push_repeat(outbuf, pos, 32u8, pad)
    if np < 0i64 { return -1i64 }
    pos = clamp_len(np as usize, outbuf.len())
  }
  return pos as i64
}

// ---------- Format syntax pre-validator (stdout=0 B on bad format) ----------

fn is_valid_spec_char(c: u8) -> bool {
  return c == 115u8 || c == 98u8 || c == 99u8 ||
         c == 100u8 || c == 105u8 || c == 117u8 || c == 111u8 ||
         c == 120u8 || c == 88u8 ||
         c == 102u8 || c == 70u8 || c == 101u8 || c == 69u8 ||
         c == 103u8 || c == 71u8
}

fn validate_format(
  fmt: &[u8],
  flen: usize,
  errbuf: &mut [u8],
  eb: &mut [u8],
  es: &mut [u8]
) -> bool
  requires flen <= fmt.len()
  requires eb.len() >= 1usize
  requires es.len() >= 1usize
{
  let mut i: usize = 0usize
  while i < flen {
    let c: u8 = fmt[i]
    if c == 92u8 {
      i = decode_escape(fmt, flen, i, false, eb, es)
      continue
    }
    if c != 37u8 {
      i = i + 1usize
      continue
    }
    i = i + 1usize
    if i >= flen {
      emit_err_str(errbuf, "printf: missing format character\n")
      return false
    }
    let mut saw_mod: bool = false
    while i < flen {
      if i < fmt.len() {
        let fc: u8 = fmt[i]
        if fc == 45u8 || fc == 43u8 || fc == 32u8 || fc == 35u8 || fc == 48u8 {
          saw_mod = true
          i = i + 1usize
        } else {
          break
        }
      } else {
        break
      }
    }
    if i < flen && i < fmt.len() && fmt[i] == 42u8 {
      saw_mod = true
      i = i + 1usize
    } else {
      while i < flen {
        if i < fmt.len() && is_ascii_digit(fmt[i]) {
          saw_mod = true
          i = i + 1usize
        } else {
          break
        }
      }
    }
    if i < flen && i < fmt.len() && fmt[i] == 46u8 {
      saw_mod = true
      i = i + 1usize
      if i < flen && i < fmt.len() && fmt[i] == 42u8 {
        i = i + 1usize
      } else {
        while i < flen {
          if i < fmt.len() && is_ascii_digit(fmt[i]) {
            i = i + 1usize
          } else {
            break
          }
        }
      }
    }
    if i >= flen || i >= fmt.len() {
      emit_err_str(errbuf, "printf: missing format character\n")
      return false
    }
    let spec: u8 = fmt[i]
    if spec == 37u8 {
      if saw_mod {
        emit_illegal_fmt(errbuf, spec)
        return false
      }
      i = i + 1usize
      continue
    }
    if !is_valid_spec_char(spec) {
      emit_illegal_fmt(errbuf, spec)
      return false
    }
    i = i + 1usize
  }
  return true
}

// ---------- Main entry point ----------

fn main() -> i32 {
  region r {
    let cap: usize = 65536usize
    let mut errbuf = alloc<u8>(512usize) in r
    let mut fmtbuf = alloc<u8>(cap) in r
    let mut argbuf = alloc<u8>(cap) in r
    let mut bbuf = alloc<u8>(cap) in r
    let mut outbuf = alloc<u8>(cap) in r
    let mut digbuf = alloc<u8>(cap) in r
    let mut numbuf = alloc<u8>(32usize) in r
    let mut bi_num = alloc<u32>(160usize) in r
    let mut bi_den = alloc<u32>(160usize) in r
    let mut bi_tmp = alloc<u32>(160usize) in r
    let mut st_buf = alloc<i64>(1usize) in r
    let mut us_buf = alloc<usize>(1usize) in r
    let mut eb_buf = alloc<u8>(1usize) in r
    let mut es_buf = alloc<u8>(1usize) in r

    let argc: i64 = cli_arg_count()
    let mut fmt_idx: i64 = argc

    let mut ai: i64 = 1i64
    while ai < argc {
      let an: i64 = cli_arg_bytes(ai as usize, fmtbuf)
      if an < 0i64 || an >= (cap as i64) || (an as usize) >= fmtbuf.len() {
        emit_err_str(errbuf, "phase_printf: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen >= 2usize && fmtbuf[0] == 45u8 {
        if alen == 2usize && fmtbuf[1] == 45u8 {
          fmt_idx = ai + 1i64
          break
        }
        if fmtbuf[1] == 45u8 {
          if str_eq_slice(fmtbuf, alen, "--help") {
            let mut hbuf = alloc<u8>(512usize) in r
            if !emit_help_stdout(hbuf) {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            return 0i32
          }
          emit_unrec_opt(errbuf, fmtbuf, alen)
          return 1i32
        }
        emit_illegal_opt(errbuf, fmtbuf[1])
        return 1i32
      }
      fmt_idx = ai
      break
    }

    if fmt_idx >= argc {
      emit_usage_err(errbuf)
      return 1i32
    }

    let fn_len: i64 = cli_arg_bytes(fmt_idx as usize, fmtbuf)
    if fn_len < 0i64 || fn_len >= (cap as i64) || (fn_len as usize) > fmtbuf.len() {
      emit_err_str(errbuf, "phase_printf: argument too long\n")
      return 1i32
    }
    let flen: usize = fn_len as usize

    if !validate_format(fmtbuf, flen, errbuf, eb_buf, es_buf) {
      return 1i32
    }

    let mut argi: i64 = fmt_idx + 1i64
    let mut out_pos: usize = 0usize
    let mut exit_rc: i32 = 0i32
    let mut stopped: bool = false

    loop {
      let start_argi: i64 = argi
      let mut fi: usize = 0usize

      while fi < flen {
        if fi >= fmtbuf.len() {
          break
        }
        let ch: u8 = fmtbuf[fi]
        if ch == 92u8 {
          if fi < flen && flen <= fmtbuf.len() {
            fi = decode_escape(fmtbuf, flen, fi, false, eb_buf, es_buf)
          } else {
            break
          }
          if out_pos <= outbuf.len() {
            let np: i64 = out_push(outbuf, out_pos, eb_buf[0])
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
          continue
        }
        if ch != 37u8 {
          if out_pos <= outbuf.len() {
            let np: i64 = out_push(outbuf, out_pos, ch)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
          fi = fi + 1usize
          continue
        }

        fi = fi + 1usize
        let mut flag_minus: bool = false
        let mut flag_plus: bool = false
        let mut flag_space: bool = false
        let mut flag_hash: bool = false
        let mut flag_zero: bool = false
        while fi < flen {
          if fi < fmtbuf.len() {
            let fc: u8 = fmtbuf[fi]
            if fc == 45u8 { flag_minus = true; fi = fi + 1usize }
            else if fc == 43u8 { flag_plus = true; fi = fi + 1usize }
            else if fc == 32u8 { flag_space = true; fi = fi + 1usize }
            else if fc == 35u8 { flag_hash = true; fi = fi + 1usize }
            else if fc == 48u8 { flag_zero = true; fi = fi + 1usize }
            else { break }
          } else {
            break
          }
        }

        let mut width: i64 = 0i64
        if fi < flen && fi < fmtbuf.len() && fmtbuf[fi] == 42u8 {
          fi = fi + 1usize
          if argi < argc {
            let wn: i64 = cli_arg_bytes(argi as usize, argbuf)
            argi = argi + 1i64
            if wn < 0i64 || wn >= (cap as i64) || (wn as usize) > argbuf.len() {
              if out_pos <= outbuf.len() { let _f: bool = flush_out(outbuf, out_pos) }
              emit_err_str(errbuf, "phase_printf: argument too long\n")
              return 1i32
            }
            let wlen: usize = wn as usize
            width = parse_i64_arg(argbuf, wlen, st_buf)
            if st_buf[0] != 0i64 {
              if out_pos <= outbuf.len() {
                let _ok: bool = flush_out(outbuf, out_pos)
                out_pos = 0usize
              }
              if st_buf[0] == 1i64 { emit_bad_num_err(errbuf, argbuf, wlen, "expected numeric value") }
              else if st_buf[0] == 2i64 { emit_bad_num_err(errbuf, argbuf, wlen, "not completely converted") }
              else if st_buf[0] == 4i64 { emit_bad_num_err(errbuf, argbuf, wlen, "Illegal byte sequence") }
              else { emit_bad_num_err(errbuf, argbuf, wlen, "Result too large") }
              return 1i32
            }
          }
          if width < 0i64 {
            flag_minus = true
            width = 0i64 - width
          }
        } else {
          while fi < flen {
            if fi < fmtbuf.len() && is_ascii_digit(fmtbuf[fi]) {
              if width < 10000000i64 {
                width = width * 10i64 + ((fmtbuf[fi] - 48u8) as i64)
              }
              fi = fi + 1usize
            } else {
              break
            }
          }
        }

        let mut has_prec: bool = false
        let mut prec: i64 = 0i64
        if fi < flen && fi < fmtbuf.len() && fmtbuf[fi] == 46u8 {
          has_prec = true
          fi = fi + 1usize
          if fi < flen && fi < fmtbuf.len() && fmtbuf[fi] == 42u8 {
            fi = fi + 1usize
            if argi < argc {
              let pn: i64 = cli_arg_bytes(argi as usize, argbuf)
              argi = argi + 1i64
              if pn < 0i64 || pn >= (cap as i64) || (pn as usize) > argbuf.len() {
                if out_pos <= outbuf.len() { let _f: bool = flush_out(outbuf, out_pos) }
                emit_err_str(errbuf, "phase_printf: argument too long\n")
                return 1i32
              }
              let plen: usize = pn as usize
              prec = parse_i64_arg(argbuf, plen, st_buf)
              if st_buf[0] != 0i64 {
                if out_pos <= outbuf.len() {
                  let _ok: bool = flush_out(outbuf, out_pos)
                  out_pos = 0usize
                }
                if st_buf[0] == 1i64 { emit_bad_num_err(errbuf, argbuf, plen, "expected numeric value") }
                else if st_buf[0] == 2i64 { emit_bad_num_err(errbuf, argbuf, plen, "not completely converted") }
                else if st_buf[0] == 4i64 { emit_bad_num_err(errbuf, argbuf, plen, "Illegal byte sequence") }
                else { emit_bad_num_err(errbuf, argbuf, plen, "Result too large") }
                return 1i32
              }
            }
            if prec < 0i64 {
              has_prec = false
              prec = 0i64
            }
          } else {
            while fi < flen {
              if fi < fmtbuf.len() && is_ascii_digit(fmtbuf[fi]) {
                if prec < 10000000i64 {
                  prec = prec * 10i64 + ((fmtbuf[fi] - 48u8) as i64)
                }
                fi = fi + 1usize
              } else {
                break
              }
            }
          }
        }

        if fi >= flen || fi >= fmtbuf.len() {
          break
        }
        let spec: u8 = fmtbuf[fi]
        fi = fi + 1usize

        if spec == 37u8 {
          if out_pos <= outbuf.len() {
            let np: i64 = out_push(outbuf, out_pos, 37u8)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
          continue
        }

        let mut arg_present: bool = false
        let mut alen: usize = 0usize
        if argi < argc {
          arg_present = true
          let an: i64 = cli_arg_bytes(argi as usize, argbuf)
          argi = argi + 1i64
          if an < 0i64 || an >= (cap as i64) || (an as usize) > argbuf.len() {
            if out_pos <= outbuf.len() { let _f: bool = flush_out(outbuf, out_pos) }
            emit_err_str(errbuf, "phase_printf: argument too long\n")
            return 1i32
          }
          alen = an as usize
        }

        if spec == 115u8 {
          let mut slen: usize = alen
          if has_prec && prec >= 0i64 && (prec as usize) < slen {
            slen = prec as usize
          }
          if out_pos <= outbuf.len() && slen <= argbuf.len() {
            let np: i64 = emit_padded_bytes(outbuf, out_pos, argbuf, slen, flag_minus, flag_zero, width)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
        } else if spec == 98u8 {
          let mut blen: usize = 0usize
          let mut bi: usize = 0usize
          let mut hit_c: bool = false
          let mut lone_nul_end: bool = false
          while bi < alen && bi < argbuf.len() {
            let bc: u8 = argbuf[bi]
            let mut out_b: u8 = bc
            if bc == 92u8 && alen <= argbuf.len() {
              bi = decode_escape(argbuf, alen, bi, true, eb_buf, es_buf)
              if es_buf[0] != 0u8 {
                hit_c = true
                break
              }
              out_b = eb_buf[0]
            } else {
              bi = bi + 1usize
            }
            if out_b == 0u8 {
              if blen == 0usize && bi == alen {
                lone_nul_end = true
              }
              break
            }
            if blen < bbuf.len() {
              bbuf[blen] = out_b
              blen = blen + 1usize
            }
          }
          if lone_nul_end {
            // Matching Apple /usr/bin/printf: %b on "\0" / "\00" / "\0400" emits a single NUL byte.
            if out_pos <= outbuf.len() {
              let np: i64 = out_push(outbuf, out_pos, 0u8)
              if np < 0i64 {
                emit_err_str(errbuf, "phase_printf: write error\n")
                return 1i32
              }
              out_pos = clamp_len(np as usize, outbuf.len())
            }
            continue
          }
          if has_prec && prec >= 0i64 && (prec as usize) < blen {
            blen = prec as usize
          }
          if hit_c {
            let pad: i64 = width - (blen as i64)
            if !flag_minus && pad > 0i64 && out_pos <= outbuf.len() {
              let pch: u8 = if flag_zero { 48u8 } else { 32u8 }
              let np: i64 = out_push_repeat(outbuf, out_pos, pch, pad)
              if np < 0i64 { emit_err_str(errbuf, "phase_printf: write error\n"); return 1i32 }
              out_pos = clamp_len(np as usize, outbuf.len())
            }
            if blen > 0usize && out_pos <= outbuf.len() && blen <= bbuf.len() {
              let np: i64 = out_push_bytes(outbuf, out_pos, bbuf, 0usize, blen)
              if np < 0i64 { emit_err_str(errbuf, "phase_printf: write error\n"); return 1i32 }
              out_pos = clamp_len(np as usize, outbuf.len())
            }
            stopped = true
            break
          }
          if out_pos <= outbuf.len() && blen <= bbuf.len() {
            let np: i64 = emit_padded_bytes(outbuf, out_pos, bbuf, blen, flag_minus, flag_zero, width)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
        } else if spec == 99u8 {
          if arg_present && alen > 0usize {
            let clen: usize = 1usize
            if out_pos <= outbuf.len() && clen <= argbuf.len() {
              let np: i64 = emit_padded_bytes(outbuf, out_pos, argbuf, clen, flag_minus, flag_zero, width)
              if np < 0i64 {
                emit_err_str(errbuf, "phase_printf: write error\n")
                return 1i32
              }
              out_pos = clamp_len(np as usize, outbuf.len())
            }
          }
        } else if spec == 100u8 || spec == 105u8 {
          let mut iv: i64 = 0i64
          if arg_present && alen <= argbuf.len() {
            iv = parse_i64_arg(argbuf, alen, st_buf)
            if st_buf[0] != 0i64 {
              if out_pos <= outbuf.len() {
                let _ok: bool = flush_out(outbuf, out_pos)
                out_pos = 0usize
              }
              if st_buf[0] == 1i64 { emit_bad_num_err(errbuf, argbuf, alen, "expected numeric value") }
              else if st_buf[0] == 2i64 { emit_bad_num_err(errbuf, argbuf, alen, "not completely converted") }
              else if st_buf[0] == 4i64 { emit_bad_num_err(errbuf, argbuf, alen, "Illegal byte sequence"); return 1i32 }
              else { emit_bad_num_err(errbuf, argbuf, alen, "Result too large") }
              exit_rc = 1i32
            }
          }
          let is_neg: bool = iv < 0i64
          let mut uv: u64 = 0u64
          if is_neg {
            if iv == (-9223372036854775807i64 - 1i64) {
              uv = 9223372036854775808u64
            } else {
              uv = (0i64 - iv) as u64
            }
          } else {
            uv = iv as u64
          }
          if out_pos <= outbuf.len() {
            let np: i64 = emit_int_spec(outbuf, out_pos, uv, is_neg, spec, flag_minus, flag_plus, flag_space, flag_hash, flag_zero, width, has_prec, prec, numbuf)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
        } else if spec == 117u8 || spec == 111u8 || spec == 120u8 || spec == 88u8 {
          let mut uv: u64 = 0u64
          if arg_present && alen <= argbuf.len() {
            uv = parse_u64_arg(argbuf, alen, st_buf)
            if st_buf[0] != 0i64 {
              if out_pos <= outbuf.len() {
                let _ok: bool = flush_out(outbuf, out_pos)
                out_pos = 0usize
              }
              if st_buf[0] == 1i64 { emit_bad_num_err(errbuf, argbuf, alen, "expected numeric value") }
              else if st_buf[0] == 2i64 { emit_bad_num_err(errbuf, argbuf, alen, "not completely converted") }
              else if st_buf[0] == 4i64 { emit_bad_num_err(errbuf, argbuf, alen, "Illegal byte sequence"); return 1i32 }
              else { emit_bad_num_err(errbuf, argbuf, alen, "Result too large") }
              exit_rc = 1i32
            }
          }
          if out_pos <= outbuf.len() {
            let np: i64 = emit_int_spec(outbuf, out_pos, uv, false, spec, flag_minus, flag_plus, flag_space, flag_hash, flag_zero, width, has_prec, prec, numbuf)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
        } else {
          let mut fv: f64 = 0.0
          if arg_present && alen <= argbuf.len() {
            fv = parse_f64_arg(argbuf, alen, digbuf, bi_num, bi_den, bi_tmp, st_buf)
            if st_buf[0] != 0i64 {
              if out_pos <= outbuf.len() {
                let _ok: bool = flush_out(outbuf, out_pos)
                out_pos = 0usize
              }
              if st_buf[0] == 1i64 { emit_bad_num_err(errbuf, argbuf, alen, "expected numeric value") }
              else if st_buf[0] == 2i64 { emit_bad_num_err(errbuf, argbuf, alen, "not completely converted") }
              else if st_buf[0] == 4i64 { emit_bad_num_err(errbuf, argbuf, alen, "Illegal byte sequence"); return 1i32 }
              else { emit_bad_num_err(errbuf, argbuf, alen, "Result too large") }
              exit_rc = 1i32
            }
          }
          if out_pos <= outbuf.len() {
            let np: i64 = emit_float_spec(outbuf, out_pos, fv, spec, flag_minus, flag_plus, flag_space, flag_hash, flag_zero, width, has_prec, prec, digbuf, bi_num, bi_den, bi_tmp, st_buf, us_buf)
            if np < 0i64 {
              emit_err_str(errbuf, "phase_printf: write error\n")
              return 1i32
            }
            out_pos = clamp_len(np as usize, outbuf.len())
          }
        }
      }

      if stopped {
        break
      }
      if argi >= argc {
        break
      }
      if argi == start_argi {
        if out_pos <= outbuf.len() {
          let _ok: bool = flush_out(outbuf, out_pos)
          out_pos = 0usize
        }
        emit_err_str(errbuf, "printf: missing format character\n")
        exit_rc = 1i32
        break
      }
    }

    if out_pos <= outbuf.len() {
      if !flush_out(outbuf, out_pos) {
        emit_err_str(errbuf, "phase_printf: write error\n")
        return 1i32
      }
    }
    return exit_rc
  }
}
