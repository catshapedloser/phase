// phase_base64: Pure safe Phase streaming RFC 4648 base64 CLI.
// Drop-in replacement for /usr/bin/base64 (encode & strict decode).
//
// Features:
//   - RFC 4648 standard base64 alphabet (A-Z, a-z, 0-9, +, /, =)
//   - Flags: -d, -D, --decode, -b, -w, --break, --wrap, -i, --input, -o, --output, -h, --help, --no-color, --
//   - Supports --break=N, --wrap=N, --input=PATH, --output=PATH, and -bN / -wN / -iPATH / -oPATH
//   - Accepts stdin (default or "-") and file inputs/outputs
//   - Exact macOS /usr/bin/base64 wrap semantics (wrap=0 emits trailing LF; wrap>0 emits LF every N chars and final LF if col>0)
//   - Fixed streaming buffers (flat RSS on multi-MB / multi-GB files)
//   - 12-bit pair lookup table fast encoder (2 lookups per 4 output chars)
//   - 4-byte unrolled fast decoder with strict RFC 4648 whitespace-ignoring state machine
//   - Fail-closed on invalid base64 chars, bad/non-canonical padding, truncated input, bad flags, and missing files
//   - Zero unsafe, zero unproven phasec verify contracts, zero external dependencies, pure ASCII

use std::fs::{open_ro, creat_file, read_fd_range, write_fd_range, close_fd};

const READ_BUF_SIZE: usize = 49152usize
const DEC_READ_BUF_SIZE: usize = 65536usize
const OUT_BUF_SIZE: usize = 65536usize
const PATH_BUF_SIZE: usize = 4096usize
const MAX_WRAP: usize = 1073741824usize

// ============================================================================
// Low-level POSIX & Buffer Helpers
// ============================================================================

fn write_all_fd(fd: i32, buf: &[u8], len: usize) -> i32
  requires len <= buf.len()
{
  if len == 0usize { return 0i32 }
  let mut off: usize = 0usize
  while off < len {
    let rem: usize = len - off
    let nw: i64 = write_fd_range(fd, &buf[off..len], rem)
    if nw <= 0i64 { return -1i32 }
    off = off + (nw as usize)
  }
  return 0i32
}

fn err_str(s: str) {
  region r {
    let n: usize = s.len()
    if n == 0usize { return }
    let mut b = alloc<u8>(n) in r
    let mut i: usize = 0usize
    while i < n {
      b[i] = str_byte(s, i)
      i = i + 1usize
    }
    let _w: i64 = write_stderr_bytes(&b[0usize..n])
  }
}

fn err_msg_with_arg(prefix: str, arg: &[u8], alen: usize, suffix: str)
  requires alen <= arg.len()
{
  err_str(prefix)
  if alen > 0usize {
    let _w: i64 = write_stderr_bytes(&arg[0usize..alen])
  }
  err_str(suffix)
}

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= PATH_BUF_SIZE { return -1i32 }
  return open_ro(&path[0usize..path_len])
}

fn open_write_trunc(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= PATH_BUF_SIZE { return -1i32 }
  // 0644 = 420
  return creat_file(&path[0usize..path_len], 420i32)
}

fn copy_bytes(dst: &mut [u8], src: &[u8], n: usize)
  requires n <= dst.len()
  requires n <= src.len()
{
  let mut i: usize = 0usize
  while i < n {
    dst[i] = src[i]
    i = i + 1usize
  }
}

fn eq_str(buf: &[u8], len: usize, s: str) -> bool
  requires len <= buf.len()
{
  if len != s.len() { return false }
  let mut i: usize = 0usize
  while i < len {
    if buf[i] != str_byte(s, i) { return false }
    i = i + 1usize
  }
  return true
}

fn starts_with_str(buf: &[u8], len: usize, prefix: str) -> bool
  requires len <= buf.len()
{
  let plen: usize = prefix.len()
  if len < plen { return false }
  let mut i: usize = 0usize
  while i < plen {
    if buf[i] != str_byte(prefix, i) { return false }
    i = i + 1usize
  }
  return true
}

fn parse_wrap(buf: &[u8], start: usize, len: usize) -> i64
  requires start <= len
  requires len <= buf.len()
{
  if start == len { return -1i64 }
  let mut val: usize = 0usize
  let mut i: usize = start
  while i < len {
    let b: u8 = buf[i]
    if b < 48u8 || b > 57u8 { return -1i64 }
    let d: usize = (b - 48u8) as usize
    if val > (MAX_WRAP - d) / 10usize { return -1i64 }
    val = val * 10usize + d
    i = i + 1usize
  }
  return val as i64
}

fn print_usage() {
  let msg: str = "Usage: phase_base64 [-Ddh] [-b num] [-i in_file] [-o out_file] [file]\n  -b, -w, --break, --wrap  break encoded output into lines of length num (0=none)\n  -D, -d, --decode         decode RFC 4648 base64 input (strict, ignores whitespace)\n  -h, --help               display this message\n  -i, --input              input file (default: \"-\" for stdin)\n  -o, --output             output file (default: \"-\" for stdout)\n  --no-color               accepted for compatibility (output is always plain text)\n"
  region r {
    let n: usize = msg.len()
    let mut b = alloc<u8>(n) in r
    let mut i: usize = 0usize
    while i < n {
      b[i] = str_byte(msg, i)
      i = i + 1usize
    }
    let _w: i64 = write_stdout_bytes(&b[0usize..n])
  }
}

// ============================================================================
// Lookup Table Initialization
// ============================================================================

fn b64_enc_char(v: usize) -> u8 {
  if v < 26usize { return (65usize + v) as u8 }
  if v < 52usize { return (97usize + (v - 26usize)) as u8 }
  if v < 62usize { return (48usize + (v - 52usize)) as u8 }
  if v == 62usize { return 43u8 } // '+'
  return 47u8                    // '/'
}

fn init_enc_tables(enc: &mut [u8], pair: &mut [u32])
  requires enc.len() >= 64usize
  requires pair.len() >= 4096usize
{
  let mut i: usize = 0usize
  while i < 64usize {
    enc[i] = b64_enc_char(i)
    i = i + 1usize
  }
  let mut k: usize = 0usize
  while k < 4096usize {
    let c0: u32 = enc[(k >> 6usize) & 63usize] as u32
    let c1: u32 = enc[k & 63usize] as u32
    pair[k] = c0 | (c1 << 8u32)
    k = k + 1usize
  }
}

fn init_dec_tables(
  dec: &mut [u8],
  d0: &mut [u32],
  d1: &mut [u32],
  d2: &mut [u32],
  d3: &mut [u32]
)
  requires dec.len() >= 256usize
  requires d0.len() >= 256usize
  requires d1.len() >= 256usize
  requires d2.len() >= 256usize
  requires d3.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    dec[i] = 255u8
    d0[i] = 0x80000000u32
    d1[i] = 0x80000000u32
    d2[i] = 0x80000000u32
    d3[i] = 0x80000000u32
    i = i + 1usize
  }
  // 'A'..'Z' -> 0..25
  i = 0usize
  while i < 26usize {
    dec[65usize + i] = i as u8
    i = i + 1usize
  }
  // 'a'..'z' -> 26..51
  i = 0usize
  while i < 26usize {
    dec[97usize + i] = (26usize + i) as u8
    i = i + 1usize
  }
  // '0'..'9' -> 52..61
  i = 0usize
  while i < 10usize {
    dec[48usize + i] = (52usize + i) as u8
    i = i + 1usize
  }
  dec[43usize] = 62u8  // '+'
  dec[47usize] = 63u8  // '/'
  dec[61usize] = 64u8  // '='
  // ASCII whitespace -> 65
  dec[32usize] = 65u8  // ' '
  dec[9usize] = 65u8   // '\t'
  dec[10usize] = 65u8  // '\n'
  dec[13usize] = 65u8  // '\r'
  dec[11usize] = 65u8  // '\v'
  dec[12usize] = 65u8  // '\f'

  // Pre-shifted little-endian output byte tables for single-OR 4-char -> 3-byte decode.
  i = 0usize
  while i < 256usize {
    let dv: u8 = dec[i]
    if dv < 64u8 {
      let v: u32 = dv as u32
      d0[i] = v << 2u32
      d1[i] = (v >> 4u32) | ((v & 15u32) << 12u32)
      d2[i] = ((v >> 2u32) << 8u32) | ((v & 3u32) << 22u32)
      d3[i] = v << 16u32
    }
    i = i + 1usize
  }
}

// ============================================================================
// Streaming Encoder
// ============================================================================

fn flush_out(out_fd: i32, out: &[u8], out_pos: usize) -> bool {
  if out_pos == 0usize { return true }
  if out_pos > out.len() { return false }
  if write_all_fd(out_fd, out, out_pos) != 0i32 {
    err_str("phase_base64: write error\n")
    return false
  }
  return true
}

fn emit_enc_quad_wrapped(
  out_fd: i32,
  out: &mut [u8],
  out_pos_in: usize,
  col_in: usize,
  wrap: usize,
  c0: u8,
  c1: u8,
  c2: u8,
  c3: u8,
  out_state: &mut [usize]
) -> bool
  requires out.len() >= 16usize
  requires out_state.len() >= 2usize
{
  let mut op: usize = out_pos_in
  let mut col: usize = col_in
  let ocap: usize = out.len()
  let mut q: [u8; 4] = [c0, c1, c2, c3]
  let mut k: usize = 0usize
  while k < 4usize {
    if op + 2usize > ocap {
      if !flush_out(out_fd, out, op) { return false }
      op = 0usize
    }
    if op < ocap {
      out[op] = q[k]
      op = op + 1usize
      col = col + 1usize
      if col == wrap {
        if op < ocap {
          out[op] = 10u8
          op = op + 1usize
        }
        col = 0usize
      }
    }
    k = k + 1usize
  }
  out_state[0usize] = op
  out_state[1usize] = col
  return true
}

// Fast 4x-unrolled block encoder: 12 input bytes (3 aligned u32 loads) -> 16 output bytes.
// Direct linear bounds on i and op let Wuffs BCE elide every load_be32 / pair[] check.
fn encode_chunk_nowrap(
  in_buf: &[u8],
  start_i: usize,
  n_quads: usize,
  out: &mut [u8],
  op_in: usize,
  pair: &[u32]
) -> usize
  requires in_buf.len() >= start_i + n_quads * 3usize + 4usize
  requires out.len() >= op_in + n_quads * 4usize
  requires pair.len() >= 4096usize
{
  let in_end: usize = start_i + n_quads * 3usize
  let out_end: usize = op_in + n_quads * 4usize
  let in_lim: usize = if in_end <= in_buf.len() { in_end } else { in_buf.len() }
  let out_lim: usize = if out_end <= out.len() { out_end } else { out.len() }
  let mut i: usize = start_i
  let mut op: usize = op_in

  while i + 12usize <= in_lim && op + 16usize <= out_lim {
    let u0: u32 = load_be32(in_buf, i)
    let u1: u32 = load_be32(in_buf, i + 4usize)
    let u2: u32 = load_be32(in_buf, i + 8usize)

    let p0: usize = ((u0 >> 20u32) & 4095u32) as usize
    let p1: usize = ((u0 >> 8u32) & 4095u32) as usize
    let p2: usize = ((((u0 & 255u32) << 4u32) | (u1 >> 28u32)) & 4095u32) as usize
    let p3: usize = ((u1 >> 16u32) & 4095u32) as usize
    let p4: usize = ((u1 >> 4u32) & 4095u32) as usize
    let p5: usize = ((((u1 & 15u32) << 8u32) | (u2 >> 24u32)) & 4095u32) as usize
    let p6: usize = ((u2 >> 12u32) & 4095u32) as usize
    let p7: usize = (u2 & 4095u32) as usize

    let w0: u32 = pair[p0] | (pair[p1] << 16u32)
    let w1: u32 = pair[p2] | (pair[p3] << 16u32)
    let w2: u32 = pair[p4] | (pair[p5] << 16u32)
    let w3: u32 = pair[p6] | (pair[p7] << 16u32)

    store_le32(out, op, w0)
    store_le32(out, op + 4usize, w1)
    store_le32(out, op + 8usize, w2)
    store_le32(out, op + 12usize, w3)

    i = i + 12usize
    op = op + 16usize
  }

  while i + 3usize <= in_lim && op + 4usize <= out_lim {
    let v0: u32 = load_be32(in_buf, i)
    let w0: u32 = pair[((v0 >> 20u32) & 4095u32) as usize] | (pair[((v0 >> 8u32) & 4095u32) as usize] << 16u32)
    store_le32(out, op, w0)
    i = i + 3usize
    op = op + 4usize
  }

  return op
}

fn encode_fd(in_fd: i32, out_fd: i32, wrap: usize) -> i32 {
  region r {
    let mut in_buf = alloc<u8>(READ_BUF_SIZE + 8usize) in r
    let mut out = alloc<u8>(OUT_BUF_SIZE + 16usize) in r
    let mut enc = alloc<u8>(64usize) in r
    let mut pair = alloc<u32>(4096usize) in r
    let mut state = alloc<usize>(2usize) in r
    init_enc_tables(enc, pair)

    let mut op: usize = 0usize
    let mut col: usize = 0usize
    let mut carry_len: usize = 0usize
    let mut c0_b: u8 = 0u8
    let mut c1_b: u8 = 0u8
    let ocap: usize = OUT_BUF_SIZE
    let wrap_mult4: bool = (wrap > 0usize) && ((wrap & 3usize) == 0usize)

    loop {
      if carry_len > 0usize {
        in_buf[0usize] = c0_b
      }
      if carry_len > 1usize {
        in_buf[1usize] = c1_b
      }
      let read_end: usize = carry_len + READ_BUF_SIZE
      if read_end > in_buf.len() {
        err_str("phase_base64: buffer error\n")
        return 1i32
      }
      let nr: i64 = read_fd_range(in_fd, &mut in_buf[carry_len..read_end], READ_BUF_SIZE)
      if nr < 0i64 {
        err_str("phase_base64: read error\n")
        return 1i32
      }
      if nr == 0i64 {
        break
      }
      let nread: usize = nr as usize
      if nread > READ_BUF_SIZE {
        err_str("phase_base64: read error\n")
        return 1i32
      }
      let total: usize = carry_len + nread
      let n_quads: usize = total / 3usize
      let full: usize = n_quads * 3usize

      if full < in_buf.len() && full == total {
        in_buf[full] = 0u8
      }

      if wrap == 0usize {
        let out_need: usize = n_quads * 4usize
        if op + out_need > ocap {
          if !flush_out(out_fd, out, op) { return 1i32 }
          op = 0usize
        }
        if n_quads > 0usize && op + n_quads * 4usize <= out.len() && 0usize + n_quads * 3usize + 4usize <= in_buf.len() {
          op = encode_chunk_nowrap(in_buf, 0usize, n_quads, out, op, pair)
        }
      } else if wrap_mult4 {
        // Fast batch path for standard multiple-of-4 wrap widths (e.g. -b 64, -b 76).
        let mut i: usize = 0usize
        while i < full {
          let rem_q_in: usize = (full - i) / 3usize
          let rem_q_line: usize = (wrap - col) / 4usize
          let mut take_q: usize = if rem_q_in < rem_q_line { rem_q_in } else { rem_q_line }
          if op + 5usize > ocap {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
          }
          let max_q_out: usize = (ocap - op - 1usize) / 4usize
          if take_q > max_q_out { take_q = max_q_out }
          if take_q > 0usize && i + take_q * 3usize + 4usize <= in_buf.len() && op + take_q * 4usize <= out.len() {
            op = encode_chunk_nowrap(in_buf, i, take_q, out, op, pair)
            i = i + take_q * 3usize
            col = col + take_q * 4usize
            if col == wrap {
              if op < ocap {
                out[op] = 10u8
                op = op + 1usize
              }
              col = 0usize
            }
          } else {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
          }
        }
      } else {
        // Wrapped path: fast quad store_le32 while space remains before next newline.
        let mut i: usize = 0usize
        while i + 3usize <= full {
          let rem_line: usize = wrap - col
          if rem_line >= 4usize && op + 4usize <= ocap && i + 4usize <= in_buf.len() {
            let v: u32 = load_be32(in_buf, i)
            let w: u32 = pair[((v >> 20u32) & 4095u32) as usize] | (pair[((v >> 8u32) & 4095u32) as usize] << 16u32)
            store_le32(out, op, w)
            op = op + 4usize
            col = col + 4usize
            if col == wrap {
              if op + 1usize > ocap {
                if !flush_out(out_fd, out, op) { return 1i32 }
                op = 0usize
              }
              if op < ocap {
                out[op] = 10u8
                op = op + 1usize
              }
              col = 0usize
            }
          } else {
            let b0: usize = in_buf[i] as usize
            let b1: usize = in_buf[i + 1usize] as usize
            let b2: usize = in_buf[i + 2usize] as usize
            let p0: u32 = pair[((b0 << 4usize) | (b1 >> 4usize)) & 4095usize]
            let p1: u32 = pair[(((b1 & 15usize) << 8usize) | b2) & 4095usize]
            if !emit_enc_quad_wrapped(
              out_fd, out, op, col, wrap,
              (p0 & 255u32) as u8, ((p0 >> 8u32) & 255u32) as u8,
              (p1 & 255u32) as u8, ((p1 >> 8u32) & 255u32) as u8,
              state
            ) {
              return 1i32
            }
            op = state[0usize]
            col = state[1usize]
          }
          i = i + 3usize
        }
      }

      carry_len = total - full
      if carry_len > 0usize {
        c0_b = in_buf[full]
      }
      if carry_len > 1usize {
        c1_b = in_buf[full + 1usize]
      }
    }

    // Emit final padded quantum if 1 or 2 bytes remain.
    if carry_len == 1usize {
      let b0: usize = c0_b as usize
      let q0: u8 = enc[(b0 >> 2usize) & 63usize]
      let q1: u8 = enc[(b0 & 3usize) << 4usize]
      if wrap == 0usize {
        if op + 4usize > ocap {
          if !flush_out(out_fd, out, op) { return 1i32 }
          op = 0usize
        }
        if op + 4usize <= ocap {
          out[op] = q0
          out[op + 1usize] = q1
          out[op + 2usize] = 61u8
          out[op + 3usize] = 61u8
          op = op + 4usize
        }
      } else {
        if !emit_enc_quad_wrapped(out_fd, out, op, col, wrap, q0, q1, 61u8, 61u8, state) {
          return 1i32
        }
        op = state[0usize]
        col = state[1usize]
      }
    } else if carry_len == 2usize {
      let b0: usize = c0_b as usize
      let b1: usize = c1_b as usize
      let q0: u8 = enc[(b0 >> 2usize) & 63usize]
      let q1: u8 = enc[((b0 & 3usize) << 4usize) | (b1 >> 4usize)]
      let q2: u8 = enc[(b1 & 15usize) << 2usize]
      if wrap == 0usize {
        if op + 4usize > ocap {
          if !flush_out(out_fd, out, op) { return 1i32 }
          op = 0usize
        }
        if op + 4usize <= ocap {
          out[op] = q0
          out[op + 1usize] = q1
          out[op + 2usize] = q2
          out[op + 3usize] = 61u8
          op = op + 4usize
        }
      } else {
        if !emit_enc_quad_wrapped(out_fd, out, op, col, wrap, q0, q1, q2, 61u8, state) {
          return 1i32
        }
        op = state[0usize]
        col = state[1usize]
      }
    }

    // Match macOS /usr/bin/base64 trailing newline behavior:
    // wrap == 0 -> always emit '\n' (even for empty input)
    // wrap > 0  -> emit '\n' only if col > 0
    if wrap == 0usize || col > 0usize {
      if op + 1usize > ocap {
        if !flush_out(out_fd, out, op) { return 1i32 }
        op = 0usize
      }
      if op < ocap {
        out[op] = 10u8
        op = op + 1usize
      }
    }

    if !flush_out(out_fd, out, op) { return 1i32 }
    return 0i32
  }
}

// ============================================================================
// Streaming Strict RFC 4648 Decoder
// ============================================================================

// Fast 4x-unrolled 16-char -> 12-byte decoder using pre-shifted u32 LUTs and store_le32.
// Stops immediately on any whitespace, '=', or invalid char so the strict state machine handles it.
fn decode_fast_run(
  in_buf: &[u8],
  i_in: usize,
  n: usize,
  out: &mut [u8],
  op_in: usize,
  ocap: usize,
  d0: &[u32],
  d1: &[u32],
  d2: &[u32],
  d3: &[u32],
  pos_out: &mut [usize]
)
  requires n <= in_buf.len()
  requires ocap + 4usize <= out.len()
  requires d0.len() >= 256usize
  requires d1.len() >= 256usize
  requires d2.len() >= 256usize
  requires d3.len() >= 256usize
  requires pos_out.len() >= 2usize
{
  let in_lim: usize = if n <= in_buf.len() { n } else { in_buf.len() }
  let out_lim: usize = if ocap <= out.len() { ocap } else { out.len() }
  let mut i: usize = i_in
  let mut op: usize = op_in

  while i + 16usize <= in_lim && op + 12usize <= out_lim {
    let c0: u32 = load_le32(in_buf, i)
    let c1: u32 = load_le32(in_buf, i + 4usize)
    let c2: u32 = load_le32(in_buf, i + 8usize)
    let c3: u32 = load_le32(in_buf, i + 12usize)

    let p0: u32 = d0[(c0 & 255u32) as usize] | d1[((c0 >> 8u32) & 255u32) as usize] | d2[((c0 >> 16u32) & 255u32) as usize] | d3[((c0 >> 24u32) & 255u32) as usize]
    let p1: u32 = d0[(c1 & 255u32) as usize] | d1[((c1 >> 8u32) & 255u32) as usize] | d2[((c1 >> 16u32) & 255u32) as usize] | d3[((c1 >> 24u32) & 255u32) as usize]
    let p2: u32 = d0[(c2 & 255u32) as usize] | d1[((c2 >> 8u32) & 255u32) as usize] | d2[((c2 >> 16u32) & 255u32) as usize] | d3[((c2 >> 24u32) & 255u32) as usize]
    let p3: u32 = d0[(c3 & 255u32) as usize] | d1[((c3 >> 8u32) & 255u32) as usize] | d2[((c3 >> 16u32) & 255u32) as usize] | d3[((c3 >> 24u32) & 255u32) as usize]

    if ((p0 | p1 | p2 | p3) & 0x80000000u32) != 0u32 {
      break
    }
    // Pack 12 output bytes into 3 aligned 32-bit stores instead of 4 overlapping unaligned stores!
    let w0: u32 = p0 | ((p1 & 255u32) << 24u32)
    let w1: u32 = (p1 >> 8u32) | ((p2 & 65535u32) << 16u32)
    let w2: u32 = (p2 >> 16u32) | (p3 << 8u32)
    store_le32(out, op, w0)
    store_le32(out, op + 4usize, w1)
    store_le32(out, op + 8usize, w2)
    i = i + 16usize
    op = op + 12usize
  }

  while i + 4usize <= in_lim && op + 3usize <= out_lim {
    let c0: u32 = load_le32(in_buf, i)
    let p0: u32 = d0[(c0 & 255u32) as usize] | d1[((c0 >> 8u32) & 255u32) as usize] | d2[((c0 >> 16u32) & 255u32) as usize] | d3[((c0 >> 24u32) & 255u32) as usize]
    if (p0 & 0x80000000u32) != 0u32 {
      break
    }
    store_le32(out, op, p0)
    i = i + 4usize
    op = op + 3usize
  }

  pos_out[0usize] = i
  pos_out[1usize] = op
}

fn decode_fd(in_fd: i32, out_fd: i32) -> i32 {
  region r {
    let mut in_buf = alloc<u8>(DEC_READ_BUF_SIZE) in r
    let mut out = alloc<u8>(OUT_BUF_SIZE + 16usize) in r
    let mut dec = alloc<u8>(256usize) in r
    let mut d0 = alloc<u32>(256usize) in r
    let mut d1 = alloc<u32>(256usize) in r
    let mut d2 = alloc<u32>(256usize) in r
    let mut d3 = alloc<u32>(256usize) in r
    let mut pos_out = alloc<usize>(2usize) in r
    init_dec_tables(dec, d0, d1, d2, d3)

    let mut op: usize = 0usize
    let ocap: usize = OUT_BUF_SIZE
    let mut qpos: usize = 0usize
    let mut q0: u32 = 0u32
    let mut q1: u32 = 0u32
    let mut q2: u32 = 0u32
    let mut seen_eq1: bool = false
    let mut done: bool = false

    loop {
      if DEC_READ_BUF_SIZE > in_buf.len() {
        err_str("phase_base64: buffer error\n")
        return 1i32
      }
      let nr: i64 = read_fd_range(in_fd, &mut in_buf[0usize..DEC_READ_BUF_SIZE], DEC_READ_BUF_SIZE)
      if nr < 0i64 {
        err_str("phase_base64: read error\n")
        return 1i32
      }
      if nr == 0i64 {
        break
      }
      let n: usize = nr as usize
      if n > DEC_READ_BUF_SIZE || n > in_buf.len() || ocap + 4usize > out.len() {
        err_str("phase_base64: read error\n")
        return 1i32
      }
      let mut i: usize = 0usize

      while i < n {
        // Fast 16-char/4-char burst decoder when aligned and not in padding state.
        if qpos == 0usize && !seen_eq1 && !done && i + 4usize <= n {
          if op + 12usize > ocap {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
          }
          decode_fast_run(in_buf, i, n, out, op, ocap, d0, d1, d2, d3, pos_out)
          i = pos_out[0usize]
          op = pos_out[1usize]
          if i >= n { break }
          if op + 12usize > ocap {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
            if i + 4usize <= n { continue }
          }
        }

        let b: u8 = in_buf[i]
        let v: u8 = dec[b as usize]
        i = i + 1usize

        if v == 65u8 {
          // Ignore ASCII whitespace anywhere in stream.
          continue
        }
        if v == 255u8 {
          err_str("phase_base64: invalid base64 character\n")
          return 1i32
        }
        if done {
          err_str("phase_base64: unexpected data after padding\n")
          return 1i32
        }

        if seen_eq1 {
          if v != 64u8 {
            err_str("phase_base64: invalid padding sequence\n")
            return 1i32
          }
          // Non-canonical trailing bits check for "=="
          if (q1 & 15u32) != 0u32 {
            err_str("phase_base64: non-canonical padding bits\n")
            return 1i32
          }
          if op + 1usize > ocap {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
          }
          if op < ocap {
            out[op] = (((q0 << 2u32) | (q1 >> 4u32)) & 255u32) as u8
            op = op + 1usize
          }
          seen_eq1 = false
          done = true
          qpos = 0usize
          continue
        }

        if v == 64u8 {
          if qpos == 2usize {
            seen_eq1 = true
            continue
          }
          if qpos == 3usize {
            // Non-canonical trailing bits check for "="
            if (q2 & 3u32) != 0u32 {
              err_str("phase_base64: non-canonical padding bits\n")
              return 1i32
            }
            if op + 2usize > ocap {
              if !flush_out(out_fd, out, op) { return 1i32 }
              op = 0usize
            }
            if op + 2usize <= ocap {
              out[op] = (((q0 << 2u32) | (q1 >> 4u32)) & 255u32) as u8
              out[op + 1usize] = ((((q1 & 15u32) << 4u32) | (q2 >> 2u32)) & 255u32) as u8
              op = op + 2usize
            }
            done = true
            qpos = 0usize
            continue
          }
          err_str("phase_base64: unexpected padding character\n")
          return 1i32
        }

        let vu: u32 = v as u32
        if qpos == 0usize {
          q0 = vu
          qpos = 1usize
        } else if qpos == 1usize {
          q1 = vu
          qpos = 2usize
        } else if qpos == 2usize {
          q2 = vu
          qpos = 3usize
        } else {
          if op + 3usize > ocap {
            if !flush_out(out_fd, out, op) { return 1i32 }
            op = 0usize
          }
          if op + 3usize <= ocap {
            let t: u32 = (q0 << 18u32) | (q1 << 12u32) | (q2 << 6u32) | vu
            out[op] = ((t >> 16u32) & 255u32) as u8
            out[op + 1usize] = ((t >> 8u32) & 255u32) as u8
            out[op + 2usize] = (t & 255u32) as u8
            op = op + 3usize
          }
          qpos = 0usize
        }
      }
    }

    if seen_eq1 || qpos != 0usize {
      err_str("phase_base64: truncated base64 input\n")
      return 1i32
    }

    if !flush_out(out_fd, out, op) { return 1i32 }
    return 0i32
  }
}

// ============================================================================
// Argument Parsing & Main
// ============================================================================

fn main() -> i32 {
  region r {
    let mut arg = alloc<u8>(PATH_BUF_SIZE) in r
    let mut in_path = alloc<u8>(PATH_BUF_SIZE) in r
    let mut out_path = alloc<u8>(PATH_BUF_SIZE) in r
    let mut in_len: usize = 0usize
    let mut out_len: usize = 0usize
    let mut has_in_flag: bool = false
    let mut has_pos_in: bool = false
    let mut has_out_flag: bool = false
    let mut decode: bool = false
    let mut wrap: usize = 0usize
    let mut end_opts: bool = false

    let argc: i64 = cli_arg_count() as i64
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= (PATH_BUF_SIZE as i64) {
        err_str("phase_base64: argument too long\n")
        return 1i32
      }
      let alen: usize = an as usize
      if alen > arg.len() {
        err_str("phase_base64: argument too long\n")
        return 1i32
      }
      if !end_opts && alen > 1usize && arg[0usize] == 45u8 {
        if eq_str(arg, alen, "--") {
          end_opts = true
        } else if eq_str(arg, alen, "-h") || eq_str(arg, alen, "--help") {
          print_usage()
          return 0i32
        } else if eq_str(arg, alen, "-d") || eq_str(arg, alen, "-D") || eq_str(arg, alen, "--decode") {
          decode = true
        } else if eq_str(arg, alen, "--no-color") {
          // Always plain output.
        } else if eq_str(arg, alen, "-b") || eq_str(arg, alen, "-w") || eq_str(arg, alen, "--break") || eq_str(arg, alen, "--wrap") {
          idx = idx + 1i64
          if idx >= argc {
            err_msg_with_arg("phase_base64: missing value for ", arg, alen, "\n")
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, arg)
          if vn < 0i64 || vn >= (PATH_BUF_SIZE as i64) {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          let vlen: usize = vn as usize
          if vlen > arg.len() {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          let wv: i64 = parse_wrap(arg, 0usize, vlen)
          if wv < 0i64 {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          wrap = wv as usize
        } else if starts_with_str(arg, alen, "--break=") {
          if alen < 8usize {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          let wv: i64 = parse_wrap(arg, 8usize, alen)
          if wv < 0i64 {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          wrap = wv as usize
        } else if starts_with_str(arg, alen, "--wrap=") {
          if alen < 7usize {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          let wv: i64 = parse_wrap(arg, 7usize, alen)
          if wv < 0i64 {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          wrap = wv as usize
        } else if alen > 2usize && (arg[1usize] == 98u8 || arg[1usize] == 119u8) {
          let wv: i64 = parse_wrap(arg, 2usize, alen)
          if wv < 0i64 {
            err_str("phase_base64: invalid wrap length\n")
            return 1i32
          }
          wrap = wv as usize
        } else if eq_str(arg, alen, "-i") || eq_str(arg, alen, "--input") {
          idx = idx + 1i64
          if idx >= argc {
            err_msg_with_arg("phase_base64: missing value for ", arg, alen, "\n")
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, in_path)
          if vn <= 0i64 || vn >= (PATH_BUF_SIZE as i64) {
            err_str("phase_base64: invalid input path\n")
            return 1i32
          }
          in_len = vn as usize
          has_in_flag = true
        } else if starts_with_str(arg, alen, "--input=") {
          let vlen: usize = alen - 8usize
          if vlen == 0usize {
            err_str("phase_base64: empty input path\n")
            return 1i32
          }
          let mut k: usize = 0usize
          while k < vlen {
            in_path[k] = arg[8usize + k]
            k = k + 1usize
          }
          in_len = vlen
          has_in_flag = true
        } else if alen > 2usize && arg[1usize] == 105u8 {
          let vlen: usize = alen - 2usize
          let mut k: usize = 0usize
          while k < vlen {
            in_path[k] = arg[2usize + k]
            k = k + 1usize
          }
          in_len = vlen
          has_in_flag = true
        } else if eq_str(arg, alen, "-o") || eq_str(arg, alen, "--output") {
          idx = idx + 1i64
          if idx >= argc {
            err_msg_with_arg("phase_base64: missing value for ", arg, alen, "\n")
            return 1i32
          }
          let vn: i64 = cli_arg_bytes(idx as usize, out_path)
          if vn <= 0i64 || vn >= (PATH_BUF_SIZE as i64) {
            err_str("phase_base64: invalid output path\n")
            return 1i32
          }
          out_len = vn as usize
          has_out_flag = true
        } else if starts_with_str(arg, alen, "--output=") {
          let vlen: usize = alen - 9usize
          if vlen == 0usize {
            err_str("phase_base64: empty output path\n")
            return 1i32
          }
          let mut k: usize = 0usize
          while k < vlen {
            out_path[k] = arg[9usize + k]
            k = k + 1usize
          }
          out_len = vlen
          has_out_flag = true
        } else if alen > 2usize && arg[1usize] == 111u8 {
          let vlen: usize = alen - 2usize
          let mut k: usize = 0usize
          while k < vlen {
            out_path[k] = arg[2usize + k]
            k = k + 1usize
          }
          out_len = vlen
          has_out_flag = true
        } else {
          err_msg_with_arg("phase_base64: unknown option: ", arg, alen, "\n")
          return 1i32
        }
      } else {
        if has_in_flag || has_pos_in {
          err_str("phase_base64: too many input files\n")
          return 1i32
        }
        if alen == 0usize || alen > in_path.len() {
          err_str("phase_base64: empty input path\n")
          return 1i32
        }
        copy_bytes(in_path, arg, alen)
        in_len = alen
        has_pos_in = true
      }
      idx = idx + 1i64
    }

    if in_len > in_path.len() || out_len > out_path.len() {
      err_str("phase_base64: path too long\n")
      return 1i32
    }

    let mut in_fd: i32 = 0i32
    let mut close_in: bool = false
    if (has_in_flag || has_pos_in) && !(in_len == 1usize && in_path[0usize] == 45u8) {
      in_fd = open_readonly(in_path, in_len)
      if in_fd < 0i32 {
        err_msg_with_arg("phase_base64: cannot open input file: ", in_path, in_len, "\n")
        return 1i32
      }
      close_in = true
    }

    let mut out_fd: i32 = 1i32
    let mut close_out: bool = false
    if has_out_flag && !(out_len == 1usize && out_path[0usize] == 45u8) {
      out_fd = open_write_trunc(out_path, out_len)
      if out_fd < 0i32 {
        if close_in {
          let _ci: i32 = close_fd(in_fd)
        }
        err_msg_with_arg("phase_base64: cannot open output file: ", out_path, out_len, "\n")
        return 1i32
      }
      close_out = true
    }

    let mut rc: i32 = 0i32
    if decode {
      rc = decode_fd(in_fd, out_fd)
    } else {
      rc = encode_fd(in_fd, out_fd, wrap)
    }

    if close_in {
      let _ci: i32 = close_fd(in_fd)
    }
    if close_out {
      let _co: i32 = close_fd(out_fd)
    }
    return rc
  }
}
