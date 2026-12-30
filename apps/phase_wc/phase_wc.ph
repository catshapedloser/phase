use std::fs::{open_ro, read_fd_range, close_fd, fstat_fields}

// phase_wc: Pure safe Phase streaming replacement for BSD /usr/bin/wc.
// Features:
//   - Flags: -l (lines), -w (words), -c (bytes), -m (UTF-8 chars), -L (max line length)
//   - Combined flags (-lw, -lc, -lwc, -cm, -mc, etc.), -- end of options
//   - Multiple files with exact BSD "total" summary line
//   - Stdin when no file arguments are given or when "-" is given
//   - Fail-closed on unknown flags (stdout=0 B, rc=1) and missing/unreadable files (rc=1)
//   - True fixed 256 KiB streaming std::fs open/read/close loop (zero whole-file mmap/buffering)
//   - O(1) fstat fast path for -c on regular files
//   - Branchless 4x-unrolled 64-bit SWAR line, word (-w/-lw/-lwc), and UTF-8 counting
//   - Zero unsafe, zero extern "C", zero external deps

const WC_BUF_CAP: usize = 262144usize

fn open_readonly(path: &[u8], path_len: usize) -> i32
  requires path_len <= path.len()
{
  if path_len == 0usize || path_len >= 4096usize { return -1i32 }
  return open_ro(&path[0usize..path_len])
}

fn read_chunk(fd: i32, buf: &mut [u8], cap: usize) -> i64
  requires cap <= buf.len()
{
  if fd == -2i32 { return read_stdin_bytes(&mut buf[0usize..cap]) }
  return read_fd_range(fd, buf, cap)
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
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = str_byte(s, i)
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_bytes(out: &mut [u8], pos: usize, src: &[u8], n: usize) -> usize
  requires n <= src.len()
{
  let mut p: usize = pos
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    out[p] = src[i]
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

// Match BSD /usr/bin/wc column formatting: printf(" %7llu", val)
fn b_push_col_u64(out: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut digits: [u8; 24] = [
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8,
    0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8
  ]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  if v == 0u64 {
    digits[0] = 48u8
    n = 1usize
  } else {
    while v > 0u64 && n < 24usize {
      digits[n] = (48u64 + (v % 10u64)) as u8
      v = v / 10u64
      n = n + 1usize
    }
  }

  let mut p: usize = b_push(out, pos, 32u8)
  if n < 7usize {
    let mut pad: usize = 7usize - n
    while pad > 0usize {
      p = b_push(out, p, 32u8)
      pad = pad - 1usize
    }
  }
  while n > 0usize {
    n = n - 1usize
    p = b_push(out, p, digits[n])
  }
  return p
}

fn emit_counts(
  out: &mut [u8],
  do_l: bool,
  do_w: bool,
  do_c: bool,
  do_m: bool,
  do_L: bool,
  lines: u64,
  words: u64,
  bytes: u64,
  chars: u64,
  max_line: u64,
  name: &[u8],
  name_len: usize,
  show_name: bool
)
  requires name_len <= name.len()
{
  let mut p: usize = 0usize
  if do_l {
    p = b_push_col_u64(out, p, lines)
  }
  if do_w {
    p = b_push_col_u64(out, p, words)
  }
  if do_c {
    p = b_push_col_u64(out, p, bytes)
  } else if do_m {
    p = b_push_col_u64(out, p, chars)
  }
  if do_L {
    p = b_push_col_u64(out, p, max_line)
  }
  if show_name {
    p = b_push(out, p, 32u8)
    if name_len > 0usize {
      p = b_push_bytes(out, p, name, name_len)
    }
  }
  p = b_push(out, p, 10u8)
  let _w: i64 = write_stdout_bytes(&out[0..p])
}

fn emit_illegal_opt(out: &mut [u8], bad: u8) {
  let mut p: usize = 0usize
  p = b_push_str(out, p, "phase_wc: illegal option -- ")
  p = b_push(out, p, bad)
  p = b_push_str(out, p, "\nusage: wc [-Lclmw] [file ...]\n")
  let _w: i64 = write_stderr_bytes(&out[0..p])
}

fn emit_file_err(out: &mut [u8], path: &[u8], path_len: usize, op: str, msg: str)
  requires path_len <= path.len()
{
  let mut p: usize = 0usize
  p = b_push_str(out, p, "phase_wc: ")
  p = b_push_bytes(out, p, path, path_len)
  p = b_push_str(out, p, ": ")
  p = b_push_str(out, p, op)
  p = b_push_str(out, p, ": ")
  p = b_push_str(out, p, msg)
  p = b_push(out, p, 10u8)
  let _w: i64 = write_stderr_bytes(&out[0..p])
}

// Exact branchless SWAR byte-match mask (bit 8k+7 = 1) for 0x0A ('\n') in a 64-bit word.
// Zero false positives, zero cross-byte borrow.
#inline
fn swar_nl_hi(w: u64) -> u64 {
  let x: u64 = w ^ 0x0A0A0A0A0A0A0A0Au64
  let lo: u64 = (x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  return ((lo | x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
}

#inline
fn swar_count_nl(w: u64) -> u64 {
  return wrapping_mul(swar_nl_hi(w) >> 7u64, 0x0101010101010101u64) >> 56u64
}

// Exact branchless SWAR mask (bit 8k+7 = 1) for ASCII whitespace:
// ' ' (0x20), '\t' (0x09), '\n' (0x0A), '\v' (0x0B), '\f' (0x0C), '\r' (0x0D).
// Zero borrows/carries across bytes for all 256 possible byte values.
#inline
fn swar_ws_hi(w: u64) -> u64 {
  let sp_x: u64 = w ^ 0x2020202020202020u64
  let sp_lo: u64 = (sp_x & 0x7F7F7F7F7F7F7F7Fu64) + 0x7F7F7F7F7F7F7F7Fu64
  let eq_sp: u64 = ((sp_lo | sp_x | 0x7F7F7F7F7F7F7F7Fu64) ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  let lo7: u64 = w & 0x7F7F7F7F7F7F7F7Fu64
  let le13: u64 = 0x8D8D8D8D8D8D8D8Du64 - lo7
  let ge9: u64 = lo7 + 0x7777777777777777u64
  let eq_tab_cr: u64 = le13 & ge9 & (w ^ 0xFFFFFFFFFFFFFFFFu64) & 0x8080808080808080u64
  return eq_sp | eq_tab_cr
}

#inline
fn swar_sum_lanes(acc: u64) -> u64 {
  // Each byte lane holds <= 240 (4 * 60 steps); fold into 16-bit lanes before
  // horizontal multiply so the total (<= 1920) never overflows a byte lane.
  let s16: u64 = (acc & 0x00FF00FF00FF00FFu64) + ((acc >> 8u64) & 0x00FF00FF00FF00FFu64)
  return wrapping_mul(s16, 0x0001000100010001u64) >> 48u64
}

// Exact branchless SWAR count of UTF-8 continuation bytes (0x80..0xBF) in a 64-bit word.
#inline
fn swar_count_utf8_cont(w: u64) -> u64 {
  let m: u64 = (w & ((w << 1u64) ^ 0xFFFFFFFFFFFFFFFFu64)) & 0x8080808080808080u64
  return wrapping_mul(m >> 7u64, 0x0101010101010101u64) >> 56u64
}

fn init_ws_lut(lut: &mut [u8])
  requires lut.len() >= 256usize
{
  let mut i: usize = 0usize
  while i < 256usize {
    lut[i] = 0u8
    i = i + 1usize
  }
  lut[9usize] = 1u8   // '\t'
  lut[10usize] = 1u8  // '\n'
  lut[11usize] = 1u8  // '\v'
  lut[12usize] = 1u8  // '\f'
  lut[13usize] = 1u8  // '\r'
  lut[32usize] = 1u8  // ' '
}

// Count lines only using 4x unrolled 64-bit SWAR with batched horizontal sums.
fn count_chunk_lines_only(buf: &[u8], n: usize) -> u64
  requires n <= buf.len()
{
  let mut lines: u64 = 0u64
  let mut acc: u64 = 0u64
  let mut steps: usize = 0usize
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let w0: u64 = load_le64(buf, i)
    let w1: u64 = load_le64(buf, i + 8usize)
    let w2: u64 = load_le64(buf, i + 16usize)
    let w3: u64 = load_le64(buf, i + 24usize)
    acc = acc + (swar_nl_hi(w0) >> 7u64) + (swar_nl_hi(w1) >> 7u64) + (swar_nl_hi(w2) >> 7u64) + (swar_nl_hi(w3) >> 7u64)
    steps = steps + 1usize
    if steps == 60usize {
      lines = lines + swar_sum_lanes(acc)
      acc = 0u64
      steps = 0usize
    }
    i = i + 32usize
  }
  lines = lines + swar_sum_lanes(acc)
  while i + 8usize <= n {
    lines = lines + swar_count_nl(load_le64(buf, i))
    i = i + 8usize
  }
  while i < n {
    if buf[i] == 10u8 {
      lines = lines + 1u64
    }
    i = i + 1usize
  }
  return lines
}

// Count words (and optionally lines) using 4x-unrolled branchless 64-bit SWAR
// with batched horizontal byte-lane sums (zero LUT, zero branches, zero multiplies inside inner loop).
fn count_chunk_lw_swar(
  buf: &[u8],
  n: usize,
  do_l: bool,
  lut: &[u8],
  state: &mut [u64]
)
  requires n <= buf.len()
  requires lut.len() >= 256usize
  requires state.len() >= 7usize
{
  let mut lines: u64 = state[0]
  let mut words: u64 = state[1]
  let mut prev_sp: u64 = state[6]
  let mut wacc: u64 = 0u64
  let mut lacc: u64 = 0u64
  let mut steps: usize = 0usize
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let w0: u64 = load_le64(buf, i)
    let w1: u64 = load_le64(buf, i + 8usize)
    let w2: u64 = load_le64(buf, i + 16usize)
    let w3: u64 = load_le64(buf, i + 24usize)
    let ws0: u64 = swar_ws_hi(w0)
    let ws1: u64 = swar_ws_hi(w1)
    let ws2: u64 = swar_ws_hi(w2)
    let ws3: u64 = swar_ws_hi(w3)
    let p0: u64 = (ws0 << 8u64) | (prev_sp << 7u64)
    let p1: u64 = (ws1 << 8u64) | ((ws0 >> 63u64) << 7u64)
    let p2: u64 = (ws2 << 8u64) | ((ws1 >> 63u64) << 7u64)
    let p3: u64 = (ws3 << 8u64) | ((ws2 >> 63u64) << 7u64)
    let s0: u64 = (ws0 ^ 0x8080808080808080u64) & p0
    let s1: u64 = (ws1 ^ 0x8080808080808080u64) & p1
    let s2: u64 = (ws2 ^ 0x8080808080808080u64) & p2
    let s3: u64 = (ws3 ^ 0x8080808080808080u64) & p3
    prev_sp = ws3 >> 63u64
    wacc = wacc + (s0 >> 7u64) + (s1 >> 7u64) + (s2 >> 7u64) + (s3 >> 7u64)
    if do_l {
      lacc = lacc + (swar_nl_hi(w0) >> 7u64) + (swar_nl_hi(w1) >> 7u64) + (swar_nl_hi(w2) >> 7u64) + (swar_nl_hi(w3) >> 7u64)
    }
    steps = steps + 1usize
    if steps == 60usize {
      words = words + swar_sum_lanes(wacc)
      wacc = 0u64
      if do_l {
        lines = lines + swar_sum_lanes(lacc)
        lacc = 0u64
      }
      steps = 0usize
    }
    i = i + 32usize
  }
  words = words + swar_sum_lanes(wacc)
  if do_l { lines = lines + swar_sum_lanes(lacc) }
  while i + 8usize <= n {
    let w: u64 = load_le64(buf, i)
    let ws: u64 = swar_ws_hi(w)
    let s: u64 = (ws ^ 0x8080808080808080u64) & ((ws << 8u64) | (prev_sp << 7u64))
    prev_sp = ws >> 63u64
    words = words + swar_sum_lanes(s >> 7u64)
    if do_l { lines = lines + swar_count_nl(w) }
    i = i + 8usize
  }
  while i < n {
    let b: u8 = buf[i]
    let sp: u64 = lut[b as usize] as u64
    if do_l && b == 10u8 { lines = lines + 1u64 }
    words = words + (prev_sp & (sp ^ 1u64))
    prev_sp = sp
    i = i + 1usize
  }
  state[0] = lines
  state[1] = words
  state[2] = state[2] + (n as u64)
  state[6] = prev_sp
}

// Count UTF-8 characters (and optionally lines) with strict RFC 3629 validation across chunks.
// Uses 4x unrolled 64-bit SWAR fast path for pure-ASCII blocks.
// utf8_st[0]=need, utf8_st[1]=min_b1, utf8_st[2]=max_b1, utf8_st[3]=err (0 ok, 1 illegal).
fn utf8_step_byte(b: u8, utf8_st: &mut [u64]) -> bool
  requires utf8_st.len() >= 4usize
{
  let need: u64 = utf8_st[0]
  if need == 0u64 {
    if b < 128u8 {
      return true
    }
    if b >= 194u8 && b <= 223u8 {
      utf8_st[0] = 1u64
      utf8_st[1] = 128u64
      utf8_st[2] = 191u64
      return true
    }
    if b == 224u8 {
      utf8_st[0] = 2u64
      utf8_st[1] = 160u64
      utf8_st[2] = 191u64
      return true
    }
    if b >= 225u8 && b <= 236u8 {
      utf8_st[0] = 2u64
      utf8_st[1] = 128u64
      utf8_st[2] = 191u64
      return true
    }
    if b == 237u8 {
      utf8_st[0] = 2u64
      utf8_st[1] = 128u64
      utf8_st[2] = 159u64
      return true
    }
    if b >= 238u8 && b <= 239u8 {
      utf8_st[0] = 2u64
      utf8_st[1] = 128u64
      utf8_st[2] = 191u64
      return true
    }
    if b == 240u8 {
      utf8_st[0] = 3u64
      utf8_st[1] = 144u64
      utf8_st[2] = 191u64
      return true
    }
    if b >= 241u8 && b <= 243u8 {
      utf8_st[0] = 3u64
      utf8_st[1] = 128u64
      utf8_st[2] = 191u64
      return true
    }
    if b == 244u8 {
      utf8_st[0] = 3u64
      utf8_st[1] = 128u64
      utf8_st[2] = 143u64
      return true
    }
    utf8_st[3] = 1u64
    return false
  }
  let bv: u64 = b as u64
  if bv < utf8_st[1] || bv > utf8_st[2] {
    utf8_st[3] = 1u64
    return false
  }
  utf8_st[0] = need - 1u64
  utf8_st[1] = 128u64
  utf8_st[2] = 191u64
  return false
}

fn count_chunk_chars_swar(
  buf: &[u8],
  n: usize,
  need_l: bool,
  lines_out: &mut [u64],
  utf8_st: &mut [u64]
) -> u64
  requires n <= buf.len()
  requires lines_out.len() >= 1usize
  requires utf8_st.len() >= 4usize
{
  let mut lines: u64 = lines_out[0]
  let mut chars: u64 = 0u64
  let mut i: usize = 0usize
  while i + 32usize <= n {
    let w0: u64 = load_le64(buf, i)
    let w1: u64 = load_le64(buf, i + 8usize)
    let w2: u64 = load_le64(buf, i + 16usize)
    let w3: u64 = load_le64(buf, i + 24usize)
    if utf8_st[0] == 0u64 && ((w0 | w1 | w2 | w3) & 0x8080808080808080u64) == 0u64 {
      chars = chars + 32u64
      if need_l {
        lines = lines + swar_count_nl(w0) + swar_count_nl(w1) + swar_count_nl(w2) + swar_count_nl(w3)
      }
      i = i + 32usize
    } else {
      let mut k: usize = 0usize
      while k < 32usize {
        let b: u8 = buf[i + k]
        let is_start: bool = utf8_step_byte(b, utf8_st)
        if utf8_st[3] != 0u64 {
          lines_out[0] = lines
          return chars
        }
        if is_start {
          chars = chars + 1u64
        }
        if need_l && b == 10u8 {
          lines = lines + 1u64
        }
        k = k + 1usize
      }
      i = i + 32usize
    }
  }
  while i + 8usize <= n {
    let w: u64 = load_le64(buf, i)
    if utf8_st[0] == 0u64 && (w & 0x8080808080808080u64) == 0u64 {
      chars = chars + 8u64
      if need_l {
        lines = lines + swar_count_nl(w)
      }
      i = i + 8usize
    } else {
      let mut k: usize = 0usize
      while k < 8usize {
        let b: u8 = buf[i + k]
        let is_start: bool = utf8_step_byte(b, utf8_st)
        if utf8_st[3] != 0u64 {
          lines_out[0] = lines
          return chars
        }
        if is_start {
          chars = chars + 1u64
        }
        if need_l && b == 10u8 {
          lines = lines + 1u64
        }
        k = k + 1usize
      }
      i = i + 8usize
    }
  }
  while i < n {
    let b: u8 = buf[i]
    let is_start: bool = utf8_step_byte(b, utf8_st)
    if utf8_st[3] != 0u64 {
      lines_out[0] = lines
      return chars
    }
    if is_start {
      chars = chars + 1u64
    }
    if need_l && b == 10u8 {
      lines = lines + 1u64
    }
    i = i + 1usize
  }
  lines_out[0] = lines
  return chars
}

// Fast branchless byte scan for words (+ optional lines, chars, max line length).
// state[0]=lines, state[1]=words, state[2]=bytes, state[3]=chars, state[4]=max_line, state[5]=cur_line, state[6]=prev_sp
fn count_chunk_full(
  buf: &[u8],
  n: usize,
  lut: &[u8],
  do_l: bool,
  do_w: bool,
  do_m: bool,
  do_L: bool,
  state: &mut [u64],
  utf8_st: &mut [u64]
)
  requires n <= buf.len()
  requires lut.len() >= 256usize
  requires state.len() >= 7usize
  requires utf8_st.len() >= 4usize
{
  let mut lines: u64 = state[0]
  let mut words: u64 = state[1]
  let mut bytes: u64 = state[2] + (n as u64)
  let mut chars: u64 = state[3]
  let mut max_line: u64 = state[4]
  let mut cur_line: u64 = state[5]
  let mut prev_sp: u64 = state[6]

  if !do_L && !do_m {
    count_chunk_lw_swar(buf, n, do_l, lut, state)
    return
  } else {
    let mut i: usize = 0usize
    while i < n {
      let b: u8 = buf[i]
      let sp: u64 = lut[b as usize] as u64
      let mut is_start: bool = true
      if do_m {
        is_start = utf8_step_byte(b, utf8_st)
        if utf8_st[3] != 0u64 {
          state[0] = lines
          state[1] = words
          state[2] = bytes
          state[3] = chars
          state[4] = max_line
          state[5] = cur_line
          state[6] = prev_sp
          return
        }
        if is_start {
          chars = chars + 1u64
        }
      }
      if do_w {
        words = words + (prev_sp & (sp ^ 1u64))
        prev_sp = sp
      }
      if b == 10u8 {
        if do_l {
          lines = lines + 1u64
        }
        if do_L {
          if cur_line > max_line {
            max_line = cur_line
          }
          cur_line = 0u64
        }
      } else if do_L {
        if do_m {
          if is_start {
            cur_line = cur_line + 1u64
          }
        } else {
          cur_line = cur_line + 1u64
        }
      }
      i = i + 1usize
    }
  }

  state[0] = lines
  state[1] = words
  state[2] = bytes
  state[3] = chars
  state[4] = max_line
  state[5] = cur_line
  state[6] = prev_sp
}

// Returns 0 = ok, 1 = I/O read error, 2 = illegal UTF-8 byte sequence
fn count_fd(
  fd: i32,
  buf: &mut [u8],
  lut: &[u8],
  do_l: bool,
  do_w: bool,
  do_c: bool,
  do_m: bool,
  do_L: bool,
  state: &mut [u64],
  lines_tmp: &mut [u64],
  utf8_st: &mut [u64]
) -> i32
  requires buf.len() >= WC_BUF_CAP
  requires lut.len() >= 256usize
  requires state.len() >= 7usize
  requires lines_tmp.len() >= 1usize
  requires utf8_st.len() >= 4usize
{
  state[0] = 0u64
  state[1] = 0u64
  state[2] = 0u64
  state[3] = 0u64
  state[4] = 0u64
  state[5] = 0u64
  state[6] = 1u64
  utf8_st[0] = 0u64
  utf8_st[1] = 128u64
  utf8_st[2] = 191u64
  utf8_st[3] = 0u64

  let lines_only: bool = do_l && !do_w && !do_m && !do_L
  let bytes_only: bool = !do_l && !do_w && do_c && !do_m && !do_L
  let chars_swar: bool = !do_w && do_m && !do_L
  let lw_swar: bool = do_w && !do_m && !do_L

  // O(1) fstat fast path for -c on regular files (matches BSD /usr/bin/wc -c).
  if bytes_only && fd >= 0i32 {
    let mut stf = tensor<u64>[8usize](0u64)
    if fstat_fields(fd, stf.as_flat_mut()) == 0i32 && (stf[1] & 61440u64) == 32768u64 {
      state[2] = stf[4]
      return 0i32
    }
  }

  let mut lines: u64 = 0u64
  let mut bytes: u64 = 0u64
  let mut chars: u64 = 0u64

  loop {
    let nr: i64 = read_chunk(fd, buf, WC_BUF_CAP)
    if nr < 0i64 {
      return 1i32
    }
    if nr == 0i64 {
      break
    }
    let n: usize = nr as usize
    if n > WC_BUF_CAP {
      return 1i32
    }
    if bytes_only {
      bytes = bytes + (n as u64)
    } else if lines_only {
      lines = lines + count_chunk_lines_only(buf, n)
      bytes = bytes + (n as u64)
    } else if lw_swar {
      count_chunk_lw_swar(buf, n, do_l, lut, state)
    } else if chars_swar {
      lines_tmp[0] = lines
      chars = chars + count_chunk_chars_swar(buf, n, do_l, lines_tmp, utf8_st)
      lines = lines_tmp[0]
      bytes = bytes + (n as u64)
      if utf8_st[3] != 0u64 {
        return 2i32
      }
    } else {
      count_chunk_full(buf, n, lut, do_l, do_w, do_m, do_L, state, utf8_st)
      if do_m && utf8_st[3] != 0u64 {
        return 2i32
      }
    }
  }

  if do_m && utf8_st[0] != 0u64 {
    return 2i32
  }

  if bytes_only || lines_only || chars_swar {
    state[0] = lines
    state[2] = bytes
    state[3] = chars
  }
  return 0i32
}

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    let mut buf = alloc<u8>(WC_BUF_CAP) in r
    let mut arg = alloc<u8>(4096usize) in r
    let mut out = alloc<u8>(4608usize) in r
    let mut lut = alloc<u8>(256usize) in r
    let mut state = alloc<u64>(8usize) in r
    let mut lines_tmp = alloc<u64>(1usize) in r
    let mut utf8_st = alloc<u64>(4usize) in r
    init_ws_lut(lut)

    let mut do_l: bool = false
    let mut do_w: bool = false
    let mut do_c: bool = false
    let mut do_m: bool = false
    let mut do_L: bool = false
    let mut any_flag: bool = false

    let mut first_file: i64 = argc
    let mut idx: i64 = 1i64
    while idx < argc {
      let an: i64 = cli_arg_bytes(idx as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        first_file = idx
        break
      }
      let len: usize = an as usize
      if len == 0usize || arg[0] != 45u8 || len == 1usize {
        first_file = idx
        break
      }
      if len == 2usize && arg[1] == 45u8 {
        first_file = idx + 1i64
        break
      }
      let mut j: usize = 1usize
      while j < len {
        let ch: u8 = arg[j]
        if ch == 108u8 {
          do_l = true
          any_flag = true
        } else if ch == 119u8 {
          do_w = true
          any_flag = true
        } else if ch == 99u8 {
          do_c = true
          do_m = false
          any_flag = true
        } else if ch == 109u8 {
          do_m = true
          do_c = false
          any_flag = true
        } else if ch == 76u8 {
          do_L = true
          any_flag = true
        } else {
          emit_illegal_opt(out, ch)
          return 1i32
        }
        j = j + 1usize
      }
      idx = idx + 1i64
    }

    if !any_flag {
      do_l = true
      do_w = true
      do_c = true
    }

    let file_count: i64 = argc - first_file
    if file_count <= 0i64 {
      let st: i32 = count_fd(-2i32, buf, lut, do_l, do_w, do_c, do_m, do_L, state, lines_tmp, utf8_st)
      if st == 2i32 {
        let mut p: usize = 0usize
        p = b_push_str(out, p, "wc: stdin: Illegal byte sequence\n")
        let _w: i64 = write_stderr_bytes(&out[0..p])
        return 1i32
      }
      if st != 0i32 {
        let mut p: usize = 0usize
        p = b_push_str(out, p, "phase_wc: stdin: read error\n")
        let _w: i64 = write_stderr_bytes(&out[0..p])
        return 1i32
      }
      emit_counts(out, do_l, do_w, do_c, do_m, do_L, state[0], state[1], state[2], state[3], state[4], arg, 0usize, false)
      return 0i32
    }

    let mut tot_l: u64 = 0u64
    let mut tot_w: u64 = 0u64
    let mut tot_c: u64 = 0u64
    let mut tot_m: u64 = 0u64
    let mut tot_L: u64 = 0u64
    let mut rc: i32 = 0i32

    let mut fi: i64 = first_file
    while fi < argc {
      let an: i64 = cli_arg_bytes(fi as usize, arg)
      if an < 0i64 || an >= 4096i64 {
        let mut p: usize = 0usize
        p = b_push_str(out, p, "phase_wc: path too long\n")
        let _w: i64 = write_stderr_bytes(&out[0..p])
        rc = 1i32
      } else {
        let plen: usize = an as usize
        let is_stdin: bool = plen == 1usize && arg[0] == 45u8
        let mut fd: i32 = -2i32
        if !is_stdin {
          fd = open_readonly(arg, plen)
        }
        if fd == -1i32 {
          emit_file_err(out, arg, plen, "open", "No such file or directory")
          rc = 1i32
        } else {
          let st: i32 = count_fd(fd, buf, lut, do_l, do_w, do_c, do_m, do_L, state, lines_tmp, utf8_st)
          if !is_stdin {
            let _cl: i32 = close_fd(fd)
          }
          if st == 2i32 {
            let mut p: usize = 0usize
            p = b_push_str(out, p, "wc: ")
            if is_stdin {
              p = b_push_str(out, p, "stdin")
            } else {
              p = b_push_bytes(out, p, arg, plen)
            }
            p = b_push_str(out, p, ": Illegal byte sequence\n")
            let _w: i64 = write_stderr_bytes(&out[0..p])
            rc = 1i32
          } else if st != 0i32 {
            emit_file_err(out, arg, plen, "read", "I/O error")
            rc = 1i32
          } else {
            tot_l = tot_l + state[0]
            tot_w = tot_w + state[1]
            tot_c = tot_c + state[2]
            tot_m = tot_m + state[3]
            if state[4] > tot_L {
              tot_L = state[4]
            }
            emit_counts(out, do_l, do_w, do_c, do_m, do_L, state[0], state[1], state[2], state[3], state[4], arg, plen, true)
          }
        }
      }
      fi = fi + 1i64
    }

    if file_count > 1i64 {
      let tlen: usize = 5usize
      arg[0] = 116u8 // 't'
      arg[1] = 111u8 // 'o'
      arg[2] = 116u8 // 't'
      arg[3] = 97u8  // 'a'
      arg[4] = 108u8 // 'l'
      emit_counts(out, do_l, do_w, do_c, do_m, do_L, tot_l, tot_w, tot_c, tot_m, tot_L, arg, tlen, true)
    }
    return rc
  }
}
