// phase_regex: Pure-Phase Linear-Time Thompson NFA / PikeVM Regex Engine
// 100% pure Phase, zero unsafe, zero external deps, pure ASCII.
// Guaranteed O(M * N) worst-case time and flat bounded memory inside a Phase region.
// Immune to catastrophic ReDoS backtracking that freezes backtracking regex engines.
// Honors NO_COLOR env var (non-empty disables ANSI colors) and --no-color flag.
//
// Commands:
//   find <pattern> <text> [--multiline] [--no-color]
//   findall <pattern> <text> [--multiline] [--no-color]
//   count <pattern> <text> [--multiline] [--no-color]
//   submatch <pattern> <text> [--multiline] [--no-color]
//   replace <pattern> <repl> <text> [--multiline] [--no-color]
//   search-file <pattern> <path> [--mode count|lines|findall|replace|grep-c]
//               [--repl <repl>] [--multiline] [--whole] [--limit N]
//               [--out <path>] [--no-color]
//   redos [--no-color]
//   selftest [--no-color]
//   demo [--no-color]
//   --help / -h

use std::env::env_is_nonempty;
use std::fs::{open_ro, fstat_fields, read_fd_range, close_fd};

fn open_readonly_fd(path_buf: &[u8], path_len: usize) -> i32 {
  if path_len == 0usize || path_len >= 4096usize || path_len > path_buf.len() {
    return -1i32
  }
  return open_ro(&path_buf[0usize..path_len])
}

fn no_color_env() -> bool {
  env_is_nonempty("NO_COLOR")
}

// ---------- NFA Opcodes ----------
// 0 = OP_CHAR        arg1 = byte (0..255), next = pc + 1
// 1 = OP_ANY         matches any byte except '\n' (10), next = pc + 1
// 2 = OP_CLASS       arg1 = class_id (0..255), next = pc + 1
// 3 = OP_SPLIT       epsilon branch: arg1 = high-priority, arg2 = low-priority
// 4 = OP_JMP         epsilon jump: arg1 = target pc
// 5 = OP_SAVE        capture save: arg1 = slot (0..31), next = pc + 1
// 6 = OP_ASSERT_BOL  zero-width '^', next = pc + 1
// 7 = OP_ASSERT_EOL  zero-width '$', next = pc + 1
// 8 = OP_MATCH       accepting state

// ---------- Small Byte & Formatting Helpers ----------

fn b_push(out: &mut [u8], pos: usize, ch: u8) -> usize {
  if pos < out.len() {
    out[pos] = ch
    return pos + 1usize
  }
  return pos
}

fn b_push_slice(out: &mut [u8], pos: usize, src: &[u8], start: usize, end: usize) -> usize {
  let mut p: usize = pos
  let mut i: usize = start
  let src_len: usize = src.len()
  let out_len: usize = out.len()
  let lim: usize = if end <= src_len { end } else { src_len }
  while i < lim && p < out_len {
    if i < src.len() && p < out.len() {
      out[p] = src[i]
    }
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn b_push_str(out: &mut [u8], pos: usize, s: str) -> usize {
  let mut p: usize = pos
  let n: usize = s.len()
  let out_len: usize = out.len()
  let mut i: usize = 0usize
  while i < n && p < out_len {
    if p < out.len() {
      out[p] = str_byte(s, i)
    }
    p = p + 1usize
    i = i + 1usize
  }
  return p
}

fn copy_str_to_buf(dst: &mut [u8], s: str) -> usize {
  let slen: usize = s.len()
  let dlen: usize = dst.len()
  let n: usize = if slen <= dlen { slen } else { dlen }
  let mut i: usize = 0usize
  while i < n {
    if i < dst.len() {
      dst[i] = str_byte(s, i)
    }
    i = i + 1usize
  }
  return n
}

fn b_push_u64(out: &mut [u8], pos: usize, v_in: u64) -> usize {
  let mut tmp: [u8; 24] = [0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8, 0u8]
  let mut n: usize = 0usize
  let mut v: u64 = v_in
  if v == 0u64 {
    return b_push(out, pos, 48u8)
  }
  while v > 0u64 && n < 24usize {
    if n < 24usize {
      tmp[n] = (48u64 + (v % 10u64)) as u8
    }
    v = v / 10u64
    n = n + 1usize
  }
  let mut p: usize = pos
  while n > 0usize {
    n = n - 1usize
    if n < 24usize {
      p = b_push(out, p, tmp[n])
    }
  }
  return p
}

fn b_push_i64(out: &mut [u8], pos: usize, v: i64) -> usize {
  if v < 0i64 {
    let p1: usize = b_push(out, pos, 45u8)
    let mag: u64 = (0i64 - v) as u64
    return b_push_u64(out, p1, mag)
  }
  return b_push_u64(out, pos, v as u64)
}

fn b_push_hex64(out: &mut [u8], pos: usize, v: u64) -> usize {
  let mut p: usize = pos
  let mut shift: u64 = 60u64
  let mut k: usize = 0usize
  while k < 16usize {
    let nib: u8 = ((v >> shift) & 15u64) as u8
    let ch: u8 = if nib < 10u8 { 48u8 + nib } else { 87u8 + nib }
    p = b_push(out, p, ch)
    if shift >= 4u64 {
      shift = shift - 4u64
    }
    k = k + 1usize
  }
  return p
}

fn b_push_ms3(out: &mut [u8], pos: usize, ns: u64) -> usize {
  // Format nanoseconds as milliseconds with 3 decimal places (rounded to nearest microsecond)
  let us: u64 = (ns + 500u64) / 1000u64
  let whole: u64 = us / 1000u64
  let frac: u64 = us % 1000u64
  let mut p: usize = b_push_u64(out, pos, whole)
  p = b_push(out, p, 46u8)
  p = b_push(out, p, (48u64 + (frac / 100u64)) as u8)
  p = b_push(out, p, (48u64 + ((frac / 10u64) % 10u64)) as u8)
  p = b_push(out, p, (48u64 + (frac % 10u64)) as u8)
  return p
}

fn b_push_us1(out: &mut [u8], pos: usize, ns: u64) -> usize {
  // Format nanoseconds as microseconds with 1 decimal place
  let tenths: u64 = (ns + 50u64) / 100u64
  let whole: u64 = tenths / 10u64
  let frac: u64 = tenths % 10u64
  let mut p: usize = b_push_u64(out, pos, whole)
  p = b_push(out, p, 46u8)
  p = b_push(out, p, (48u64 + frac) as u8)
  return p
}

fn b_push_cstr(out: &mut [u8], pos: usize, s: &[u8]) -> usize {
  return b_push_slice(out, pos, s, 0usize, s.len())
}

// Phase Quantum ANSI 24-bit color escape helpers (emitted purely from ASCII bytes)
fn b_ansi_rgb(out: &mut [u8], pos: usize, color_on: i32, r: u64, g: u64, b: u64, bold: i32) -> usize {
  if color_on == 0i32 { return pos }
  let mut p: usize = pos
  p = b_push(out, p, 27u8)
  p = b_push(out, p, 91u8)
  if bold != 0i32 {
    p = b_push(out, p, 49u8)
    p = b_push(out, p, 59u8)
  }
  p = b_push(out, p, 51u8)
  p = b_push(out, p, 56u8)
  p = b_push(out, p, 59u8)
  p = b_push(out, p, 50u8)
  p = b_push(out, p, 59u8)
  p = b_push_u64(out, p, r)
  p = b_push(out, p, 59u8)
  p = b_push_u64(out, p, g)
  p = b_push(out, p, 59u8)
  p = b_push_u64(out, p, b)
  p = b_push(out, p, 109u8)
  return p
}

fn b_ansi_reset(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  if color_on == 0i32 { return pos }
  let mut p: usize = pos
  p = b_push(out, p, 27u8)
  p = b_push(out, p, 91u8)
  p = b_push(out, p, 48u8)
  p = b_push(out, p, 109u8)
  return p
}

fn b_c_purple(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  return b_ansi_rgb(out, pos, color_on, 168u64, 85u64, 247u64, 1i32)
}

fn b_c_blue(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  return b_ansi_rgb(out, pos, color_on, 37u64, 99u64, 235u64, 1i32)
}

fn b_c_cyan(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  return b_ansi_rgb(out, pos, color_on, 34u64, 211u64, 238u64, 0i32)
}

fn b_c_amber(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  return b_ansi_rgb(out, pos, color_on, 245u64, 158u64, 11u64, 1i32)
}

fn b_c_dim(out: &mut [u8], pos: usize, color_on: i32) -> usize {
  return b_ansi_rgb(out, pos, color_on, 148u64, 163u64, 184u64, 0i32)
}

fn flush_stdout(out: &mut [u8], pos: usize) -> usize {
  if pos > 0usize {
    let _w: i64 = write_stdout_bytes(&out[0..pos])
  }
  return 0usize
}

fn flush_if_near_full(out: &mut [u8], pos: usize, reserve: usize) -> usize {
  if pos + reserve >= out.len() {
    return flush_stdout(out, pos)
  }
  return pos
}

#inline
fn fnv1a_byte(h: u64, b: u8) -> u64 {
  return wrapping_mul(h ^ (b as u64), 1099511628211u64)
}

#inline
fn fnv1a_u64(h: u64, v: u64) -> u64 {
  let mut x: u64 = h
  x = wrapping_mul(x ^ (v & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 8u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 16u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 24u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 32u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 40u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 48u64) & 255u64), 1099511628211u64)
  x = wrapping_mul(x ^ ((v >> 56u64) & 255u64), 1099511628211u64)
  return x
}

#inline
fn fnv1a_slice(h: u64, data: &[u8], start: usize, end: usize) -> u64 {
  let mut x: u64 = h
  let mut i: usize = start
  let dlen: usize = data.len()
  let lim: usize = if end <= dlen { end } else { dlen }
  while i < lim {
    if i < data.len() {
      x = wrapping_mul(x ^ (data[i] as u64), 1099511628211u64)
    }
    i = i + 1usize
  }
  return x
}

// ---------- SWAR Byte & Prefix Scanners (load_le32, zero false misses) ----------

#inline
fn find_byte_swar(data: &[u8], start: usize, end: usize, target: u8) -> usize {
  let dlen: usize = data.len()
  let lim: usize = if end <= dlen { end } else { dlen }
  let mut i: usize = start
  if i + 4usize <= lim {
    let rep: u32 = wrapping_mul(target as u32, 16843009u32)
    let wlim: usize = lim - 4usize
    while i <= wlim {
      let v: u32 = load_le32(data, i) ^ rep
      let z: u32 = wrapping_sub(v, 16843009u32) & (!v) & 2155905152u32
      if z != 0u32 {
        return i + ((ctz32(z) >> 3u32) as usize)
      }
      i = i + 4usize
    }
  }
  while i < lim {
    if i < data.len() {
      if data[i] == target { return i }
    }
    i = i + 1usize
  }
  return lim
}

#inline
fn find_prefix_swar(data: &[u8], start: usize, end: usize, prefix_bytes: &[u8], prefix_len: usize) -> usize {
  let dlen: usize = data.len()
  let lim: usize = if end <= dlen { end } else { dlen }
  let plen: usize = if prefix_len <= prefix_bytes.len() { prefix_len } else { prefix_bytes.len() }
  if plen < 2usize || start + plen > lim { return lim }
  let p0: u8 = if 0usize < prefix_bytes.len() { prefix_bytes[0] } else { 0u8 }
  let p1: u8 = if 1usize < prefix_bytes.len() { prefix_bytes[1] } else { 0u8 }
  let stop: usize = lim - plen + 1usize
  if plen >= 4usize {
    let p32: u32 = load_le32(prefix_bytes, 0usize)
    let mut sp: usize = start
    while sp < stop {
      sp = find_byte_swar(data, sp, stop, p0)
      if sp >= stop { return lim }
      if load_le32(data, sp) == p32 {
        let mut k: usize = 4usize
        let mut ok: i32 = 1i32
        while k < plen {
          if sp + k < data.len() && k < prefix_bytes.len() {
            if data[sp + k] != prefix_bytes[k] {
              ok = 0i32
              break
            }
          }
          k = k + 1usize
        }
        if ok != 0i32 { return sp }
      }
      sp = sp + 1usize
    }
    return lim
  }
  let mut sp: usize = start
  while sp < stop {
    sp = find_byte_swar(data, sp, stop, p0)
    if sp >= stop { return lim }
    if sp + 1usize < data.len() {
      if data[sp + 1usize] == p1 {
        let mut k: usize = 2usize
        let mut ok: i32 = 1i32
        while k < plen {
          if sp + k < data.len() && k < prefix_bytes.len() {
            if data[sp + k] != prefix_bytes[k] {
              ok = 0i32
              break
            }
          }
          k = k + 1usize
        }
        if ok != 0i32 { return sp }
      }
    }
    sp = sp + 1usize
  }
  return lim
}

// ---------- UTF-8 Validation & Decoding (RFC 3629, Zero Unsafe) ----------

#inline
fn is_ascii_buf(data: &[u8], data_len: usize) -> bool {
  let lim: usize = if data_len <= data.len() { data_len } else { data.len() }
  let mut i: usize = 0usize
  if i + 4usize <= lim {
    let wlim: usize = lim - 4usize
    while i <= wlim {
      if (load_le32(data, i) & 2155905152u32) != 0u32 {
        return false
      }
      i = i + 4usize
    }
  }
  while i < lim {
    if i < data.len() {
      if data[i] >= 128u8 { return false }
    }
    i = i + 1usize
  }
  return true
}

fn validate_utf8(data: &[u8], data_len: usize) -> bool {
  let lim: usize = if data_len <= data.len() { data_len } else { data.len() }
  let mut i: usize = 0usize
  while i < lim {
    if i + 4usize <= lim {
      if (load_le32(data, i) & 2155905152u32) == 0u32 {
        i = i + 4usize
        continue
      }
    }
    let b0: u8 = data[i]
    if b0 < 128u8 {
      i = i + 1usize
      continue
    }
    if b0 >= 194u8 && b0 <= 223u8 {
      let i1: usize = i + 1usize
      if i1 >= lim { return false }
      let b1: u8 = data[i1]
      if (b1 & 192u8) != 128u8 { return false }
      i = i + 2usize
      continue
    }
    if b0 >= 224u8 && b0 <= 239u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      if i2 >= lim { return false }
      let b1: u8 = data[i1]
      let b2: u8 = data[i2]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 { return false }
      if b0 == 224u8 && b1 < 160u8 { return false }
      if b0 == 237u8 && b1 > 159u8 { return false }
      i = i + 3usize
      continue
    }
    if b0 >= 240u8 && b0 <= 244u8 {
      let i1: usize = i + 1usize
      let i2: usize = i + 2usize
      let i3: usize = i + 3usize
      if i3 >= lim { return false }
      let b1: u8 = data[i1]
      let b2: u8 = data[i2]
      let b3: u8 = data[i3]
      if (b1 & 192u8) != 128u8 || (b2 & 192u8) != 128u8 || (b3 & 192u8) != 128u8 { return false }
      if b0 == 240u8 && b1 < 144u8 { return false }
      if b0 == 244u8 && b1 > 143u8 { return false }
      i = i + 4usize
      continue
    }
    return false
  }
  return true
}

#inline
fn utf8_decode_at(data: &[u8], data_len: usize, pos: usize, len_box: &mut [usize]) -> u32
{
  if len_box.len() == 0usize { return 0u32 }
  let lim: usize = if data_len <= data.len() { data_len } else { data.len() }
  if pos >= lim || pos >= data.len() {
    len_box[0] = 0usize
    return 0u32
  }
  let b0: u8 = data[pos]
  if b0 < 128u8 {
    len_box[0] = 1usize
    return b0 as u32
  }
  if b0 >= 194u8 && b0 <= 223u8 {
    let i1: usize = pos + 1usize
    if i1 < lim && i1 < data.len() {
      let b1: u8 = data[i1]
      if (b1 & 192u8) == 128u8 {
        len_box[0] = 2usize
        return (((b0 & 31u8) as u32) << 6u32) | ((b1 & 63u8) as u32)
      }
    }
  } else if b0 >= 224u8 && b0 <= 239u8 {
    let i1: usize = pos + 1usize
    let i2: usize = pos + 2usize
    if i2 < lim && i2 < data.len() {
      let b1: u8 = data[i1]
      let b2: u8 = data[i2]
      if (b1 & 192u8) == 128u8 && (b2 & 192u8) == 128u8 {
        if (b0 != 224u8 || b1 >= 160u8) && (b0 != 237u8 || b1 <= 159u8) {
          len_box[0] = 3usize
          return (((b0 & 15u8) as u32) << 12u32) | (((b1 & 63u8) as u32) << 6u32) | ((b2 & 63u8) as u32)
        }
      }
    }
  } else if b0 >= 240u8 && b0 <= 244u8 {
    let i1: usize = pos + 1usize
    let i2: usize = pos + 2usize
    let i3: usize = pos + 3usize
    if i3 < lim && i3 < data.len() {
      let b1: u8 = data[i1]
      let b2: u8 = data[i2]
      let b3: u8 = data[i3]
      if (b1 & 192u8) == 128u8 && (b2 & 192u8) == 128u8 && (b3 & 192u8) == 128u8 {
        if (b0 != 240u8 || b1 >= 144u8) && (b0 != 244u8 || b1 <= 143u8) {
          len_box[0] = 4usize
          return (((b0 & 7u8) as u32) << 18u32) | (((b1 & 63u8) as u32) << 12u32) | (((b2 & 63u8) as u32) << 6u32) | ((b3 & 63u8) as u32)
        }
      }
    }
  }
  len_box[0] = 0usize
  return 0u32
}

// ---------- 256-Bit Character Class Bitmap Helpers ----------

#inline
fn class_set_bit(class_bits: &mut [u64], cid: usize, b: u8) -> () {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < class_bits.len() {
    class_bits[w] = class_bits[w] | (1u64 << ((b & 63u8) as u64))
  }
}

#inline
fn class_has_bit(class_bits: &[u64], cid: usize, b: u8) -> bool {
  let w: usize = cid * 4usize + ((b as usize) >> 6usize)
  if w < class_bits.len() {
    return (class_bits[w] & (1u64 << ((b & 63u8) as u64))) != 0u64
  }
  return false
}

fn class_clear(class_bits: &mut [u64], cid: usize) -> () {
  let base: usize = cid * 4usize
  let clen: usize = class_bits.len()
  if base + 3usize < clen {
    let b1: usize = base + 1usize
    let b2: usize = base + 2usize
    let b3: usize = base + 3usize
    if base < clen { class_bits[base] = 0u64 }
    if b1 < clen { class_bits[b1] = 0u64 }
    if b2 < clen { class_bits[b2] = 0u64 }
    if b3 < clen { class_bits[b3] = 0u64 }
  }
}

fn class_invert(class_bits: &mut [u64], cid: usize) -> () {
  let base: usize = cid * 4usize
  let clen: usize = class_bits.len()
  if base + 3usize < clen {
    let all1: u64 = 18446744073709551615u64
    let b1: usize = base + 1usize
    let b2: usize = base + 2usize
    let b3: usize = base + 3usize
    if base < clen { class_bits[base] = class_bits[base] ^ all1 }
    if b1 < clen { class_bits[b1] = class_bits[b1] ^ all1 }
    if b2 < clen { class_bits[b2] = class_bits[b2] ^ all1 }
    if b3 < clen { class_bits[b3] = class_bits[b3] ^ all1 }
  }
}

fn class_add_range(class_bits: &mut [u64], cid: usize, lo: u8, hi: u8) -> () {
  let mut c: u32 = lo as u32
  let end: u32 = hi as u32
  while c <= end {
    class_set_bit(class_bits, cid, c as u8)
    c = c + 1u32
  }
}

fn class_add_digit(class_bits: &mut [u64], cid: usize, neg: i32) -> () {
  if neg == 0i32 {
    class_add_range(class_bits, cid, 48u8, 57u8)
  } else {
    let mut c: u32 = 0u32
    while c < 256u32 {
      if c < 48u32 || c > 57u32 {
        class_set_bit(class_bits, cid, c as u8)
      }
      c = c + 1u32
    }
  }
}

fn class_add_word(class_bits: &mut [u64], cid: usize, neg: i32) -> () {
  let mut c: u32 = 0u32
  while c < 256u32 {
    let is_w: bool = (c >= 48u32 && c <= 57u32) || (c >= 65u32 && c <= 90u32) || (c >= 97u32 && c <= 122u32) || c == 95u32
    if (neg == 0i32 && is_w) || (neg != 0i32 && !is_w) {
      class_set_bit(class_bits, cid, c as u8)
    }
    c = c + 1u32
  }
}

fn class_add_space(class_bits: &mut [u64], cid: usize, neg: i32) -> () {
  let mut c: u32 = 0u32
  while c < 256u32 {
    let is_s: bool = c == 32u32 || c == 9u32 || c == 10u32 || c == 13u32 || c == 12u32 || c == 11u32
    if (neg == 0i32 && is_s) || (neg != 0i32 && !is_s) {
      class_set_bit(class_bits, cid, c as u8)
    }
    c = c + 1u32
  }
}

fn ucls_reset(ucls_meta: &mut [i32]) -> () {
  let mlen: usize = ucls_meta.len()
  let mut i: usize = 0usize
  while i < mlen {
    if i < ucls_meta.len() { ucls_meta[i] = 0i32 }
    i = i + 1usize
  }
}

fn ucls_init_class(ucls_meta: &mut [i32], cid: usize) -> () {
  let mbase: usize = cid * 4usize
  if mbase + 3usize < ucls_meta.len() {
    ucls_meta[mbase] = 0i32
    ucls_meta[mbase + 1usize] = if 1024usize < ucls_meta.len() { ucls_meta[1024usize] } else { 0i32 }
    ucls_meta[mbase + 2usize] = 0i32
    ucls_meta[mbase + 3usize] = 0i32
  }
}

fn ucls_add_range(
  ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  cid: usize, lo: u32, hi: u32
) -> i32 {
  let mbase: usize = cid * 4usize
  if mbase + 3usize >= ucls_meta.len() || 1024usize >= ucls_meta.len() { return -11i32 }
  let ridx: usize = ucls_meta[1024usize] as usize
  let off: usize = ridx * 2usize
  if off + 1usize >= ucls_ranges.len() { return -11i32 }
  ucls_ranges[off] = lo
  ucls_ranges[off + 1usize] = hi
  ucls_meta[1024usize] = (ridx + 1usize) as i32
  ucls_meta[mbase + 2usize] = ucls_meta[mbase + 2usize] + 1i32
  return 0i32
}

fn class_has_cp(
  class_bits: &[u64], ucls_meta: &[i32], ucls_ranges: &[u32],
  cid: usize, cp: u32
) -> bool {
  if cp < 256u32 {
    return class_has_bit(class_bits, cid, cp as u8)
  }
  let mbase: usize = cid * 4usize
  if mbase + 3usize >= ucls_meta.len() { return false }
  let neg: i32 = ucls_meta[mbase]
  let rstart: usize = ucls_meta[mbase + 1usize] as usize
  let rcount: usize = ucls_meta[mbase + 2usize] as usize
  let flags: i32 = ucls_meta[mbase + 3usize]
  let mut pos_hit: bool = flags != 0i32
  if !pos_hit && rcount > 0usize {
    let mut ri: usize = 0usize
    while ri < rcount {
      let off: usize = (rstart + ri) * 2usize
      if off + 1usize < ucls_ranges.len() {
        let lo: u32 = ucls_ranges[off]
        let hi: u32 = ucls_ranges[off + 1usize]
        if cp >= lo && cp <= hi {
          pos_hit = true
          break
        }
      }
      ri = ri + 1usize
    }
  }
  if neg != 0i32 { return !pos_hit }
  return pos_hit
}

// ---------- Thompson NFA Bytecode Compiler ----------
// Compiler state in `st`:
//   st[0] = pos in pattern
//   st[1] = inst_len
//   st[2] = class_len
//   st[3] = num_groups (capturing groups 1..15)
//   st[4] = error_code (0 = ok, <0 = error)
//   st[5] = depth

fn emit_inst(
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  st: &mut [i32], opc: u8, a1: i32, a2: i32
) -> i32
  requires(st.len() >= 6usize)
{
  let idx: usize = st[1] as usize
  if idx >= op.len() || idx >= arg1.len() || idx >= arg2.len() {
    st[4] = -10i32
    return -1i32
  }
  op[idx] = opc
  arg1[idx] = a1
  arg2[idx] = a2
  st[1] = st[1] + 1i32
  return idx as i32
}

fn shift_insts_right1(
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  st: &mut [i32], base: i32
) -> i32
  requires(st.len() >= 6usize)
{
  let cur_len: i32 = st[1]
  if (cur_len as usize) >= op.len() || (cur_len as usize) >= arg1.len() || (cur_len as usize) >= arg2.len() {
    st[4] = -10i32
    return -1i32
  }
  let mut k: i32 = cur_len
  while k > base {
    let dst: usize = k as usize
    let src: usize = (k - 1i32) as usize
    if dst < op.len() && src < op.len() && dst < arg1.len() && src < arg1.len() && dst < arg2.len() && src < arg2.len() {
      let opc: u8 = op[src]
      let mut a1: i32 = arg1[src]
      let mut a2: i32 = arg2[src]
      if opc == 4u8 {
        if a1 >= base { a1 = a1 + 1i32 }
      } else if opc == 3u8 {
        if a1 >= base { a1 = a1 + 1i32 }
        if a2 >= base { a2 = a2 + 1i32 }
      }
      op[dst] = opc
      arg1[dst] = a1
      arg2[dst] = a2
    }
    k = k - 1i32
  }
  st[1] = cur_len + 1i32
  return 0i32
}

fn alloc_class(class_bits: &mut [u64], ucls_meta: &mut [i32], st: &mut [i32]) -> i32
  requires(st.len() >= 6usize)
{
  let cid: usize = st[2] as usize
  if (cid + 1usize) * 4usize > class_bits.len() {
    st[4] = -11i32
    return -1i32
  }
  class_clear(class_bits, cid)
  ucls_init_class(ucls_meta, cid)
  st[2] = st[2] + 1i32
  return cid as i32
}

fn decode_escape_char(b: u8) -> u8 {
  if b == 110u8 { return 10u8 } // \n
  if b == 114u8 { return 13u8 } // \r
  if b == 116u8 { return 9u8 }  // \t
  if b == 102u8 { return 12u8 } // \f
  if b == 118u8 { return 11u8 } // \v
  return b
}

fn parse_char_class(
  pat: &[u8], pat_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  class_bits: &mut [u64], ucls_meta: &mut [i32], ucls_ranges: &mut [u32], st: &mut [i32]
) -> ()
  requires(st.len() >= 6usize)
{
  // Caller consumed '['
  let cid: i32 = alloc_class(class_bits, ucls_meta, st)
  if cid < 0i32 { return }
  let cidu: usize = cid as usize
  let mbase: usize = cidu * 4usize
  let plen: usize = if pat_len <= pat.len() { pat_len } else { pat.len() }

  let mut neg: i32 = 0i32
  let s0: usize = st[0] as usize
  if s0 < plen && s0 < pat.len() {
    if pat[s0] == 94u8 {
      neg = 1i32
      st[0] = st[0] + 1i32
    }
  }
  if mbase < ucls_meta.len() {
    ucls_meta[mbase] = neg
  }

  let mut cp_len_box: [usize; 1] = [0usize]
  let mut first: i32 = 1i32
  let mut closed: i32 = 0i32
  while (st[0] as usize) < plen {
    let p0: usize = st[0] as usize
    if p0 >= pat.len() { break }
    let c0: u8 = pat[p0]
    if c0 == 93u8 && first == 0i32 {
      st[0] = st[0] + 1i32
      closed = 1i32
      break
    }
    first = 0i32

    // Read item (could be shorthand \d/\w/\s or single Unicode codepoint, possibly range start)
    let mut is_shorthand: i32 = 0i32
    let mut cp_lo: u32 = 0u32
    if c0 == 92u8 {
      st[0] = st[0] + 1i32
      let pe: usize = st[0] as usize
      if pe >= plen || pe >= pat.len() {
        st[4] = -3i32
        return
      }
      let ec: u8 = pat[pe]
      if ec < 128u8 {
        st[0] = st[0] + 1i32
        if ec == 100u8 { class_add_digit(class_bits, cidu, 0i32); is_shorthand = 1i32 }
        else if ec == 68u8 {
          class_add_digit(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = ucls_meta[mbase + 3usize] | 1i32 }
          is_shorthand = 1i32
        }
        else if ec == 119u8 { class_add_word(class_bits, cidu, 0i32); is_shorthand = 1i32 }
        else if ec == 87u8 {
          class_add_word(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = ucls_meta[mbase + 3usize] | 2i32 }
          is_shorthand = 1i32
        }
        else if ec == 115u8 { class_add_space(class_bits, cidu, 0i32); is_shorthand = 1i32 }
        else if ec == 83u8 {
          class_add_space(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = ucls_meta[mbase + 3usize] | 4i32 }
          is_shorthand = 1i32
        }
        else { cp_lo = decode_escape_char(ec) as u32 }
      } else {
        cp_lo = utf8_decode_at(pat, plen, pe, &mut cp_len_box[0..1])
        if cp_len_box[0] == 0usize { st[4] = -8i32; return }
        st[0] = st[0] + (cp_len_box[0] as i32)
      }
    } else if c0 < 128u8 {
      cp_lo = c0 as u32
      st[0] = st[0] + 1i32
    } else {
      cp_lo = utf8_decode_at(pat, plen, p0, &mut cp_len_box[0..1])
      if cp_len_box[0] == 0usize { st[4] = -8i32; return }
      st[0] = st[0] + (cp_len_box[0] as i32)
    }

    if is_shorthand != 0i32 {
      continue
    }

    // Check for range a-z (only if '-' is followed by a non-']' char)
    let p_dash: usize = st[0] as usize
    let p_next: usize = p_dash + 1usize
    if p_next < plen && p_dash < pat.len() && p_next < pat.len() {
      if pat[p_dash] == 45u8 && pat[p_next] != 93u8 {
        st[0] = st[0] + 1i32
        let p_hi: usize = st[0] as usize
        let mut cp_hi: u32 = 0u32
        if p_hi >= pat.len() {
          st[4] = -3i32
          return
        }
        if pat[p_hi] == 92u8 {
          st[0] = st[0] + 1i32
          let pe2: usize = st[0] as usize
          if pe2 >= plen || pe2 >= pat.len() {
            st[4] = -3i32
            return
          }
          let ec2: u8 = pat[pe2]
          if ec2 < 128u8 {
            st[0] = st[0] + 1i32
            if ec2 == 100u8 || ec2 == 68u8 || ec2 == 119u8 || ec2 == 87u8 || ec2 == 115u8 || ec2 == 83u8 {
              st[4] = -4i32
              return
            }
            cp_hi = decode_escape_char(ec2) as u32
          } else {
            cp_hi = utf8_decode_at(pat, plen, pe2, &mut cp_len_box[0..1])
            if cp_len_box[0] == 0usize { st[4] = -8i32; return }
            st[0] = st[0] + (cp_len_box[0] as i32)
          }
        } else if pat[p_hi] < 128u8 {
          cp_hi = pat[p_hi] as u32
          st[0] = st[0] + 1i32
        } else {
          cp_hi = utf8_decode_at(pat, plen, p_hi, &mut cp_len_box[0..1])
          if cp_len_box[0] == 0usize { st[4] = -8i32; return }
          st[0] = st[0] + (cp_len_box[0] as i32)
        }
        if cp_hi < cp_lo {
          st[4] = -4i32
          return
        }
        if cp_lo < 256u32 {
          let lo_b: u8 = cp_lo as u8
          let hi_b: u8 = if cp_hi < 256u32 { cp_hi as u8 } else { 255u8 }
          class_add_range(class_bits, cidu, lo_b, hi_b)
        }
        if cp_hi >= 256u32 {
          let lo_u: u32 = if cp_lo >= 256u32 { cp_lo } else { 256u32 }
          let urc: i32 = ucls_add_range(ucls_meta, ucls_ranges, cidu, lo_u, cp_hi)
          if urc < 0i32 { st[4] = urc; return }
        }
      } else {
        if cp_lo < 256u32 {
          class_set_bit(class_bits, cidu, cp_lo as u8)
        } else {
          let urc: i32 = ucls_add_range(ucls_meta, ucls_ranges, cidu, cp_lo, cp_lo)
          if urc < 0i32 { st[4] = urc; return }
        }
      }
    } else {
      if cp_lo < 256u32 {
        class_set_bit(class_bits, cidu, cp_lo as u8)
      } else {
        let urc: i32 = ucls_add_range(ucls_meta, ucls_ranges, cidu, cp_lo, cp_lo)
        if urc < 0i32 { st[4] = urc; return }
      }
    }
  }

  if closed == 0i32 {
    st[4] = -2i32
    return
  }
  if neg != 0i32 {
    class_invert(class_bits, cidu)
  }
  let _e = emit_inst(op, arg1, arg2, st, 2u8, cid, 0i32)
}

fn parse_atom(
  pat: &[u8], pat_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  class_bits: &mut [u64], ucls_meta: &mut [i32], ucls_ranges: &mut [u32], st: &mut [i32]
) -> i32
  requires(st.len() >= 6usize)
{
  if st[4] != 0i32 { return -1i32 }
  let plen: usize = if pat_len <= pat.len() { pat_len } else { pat.len() }
  let p: usize = st[0] as usize
  if p >= plen || p >= pat.len() { return 0i32 }
  let ch: u8 = pat[p]

  if ch == 40u8 {
    // '(' capturing or '(?:' non-capturing
    if st[5] >= 64i32 {
      st[4] = -12i32
      return -1i32
    }
    st[0] = st[0] + 1i32
    let mut non_cap: i32 = 0i32
    let p1: usize = st[0] as usize
    let p2: usize = p1 + 1usize
    if p2 < plen && p1 < pat.len() && p2 < pat.len() && pat[p1] == 63u8 && pat[p2] == 58u8 {
      non_cap = 1i32
      st[0] = st[0] + 2i32
    } else if p1 < plen && p1 < pat.len() {
      if pat[p1] == 63u8 {
        // Unsupported '(?...' extension -> explicit syntax error
        st[4] = -7i32
        return -1i32
      }
    }

    let mut gid: i32 = -1i32
    if non_cap == 0i32 {
      if st[3] >= 15i32 {
        st[4] = -13i32
        return -1i32
      }
      st[3] = st[3] + 1i32
      gid = st[3]
      let _s0 = emit_inst(op, arg1, arg2, st, 5u8, gid * 2i32, 0i32)
    }

    st[5] = st[5] + 1i32
    parse_alt(pat, plen, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
    st[5] = st[5] - 1i32
    if st[4] != 0i32 { return -1i32 }

    let pend: usize = st[0] as usize
    if pend >= plen || pend >= pat.len() {
      st[4] = -1i32
      return -1i32
    }
    if pat[pend] != 41u8 {
      st[4] = -1i32
      return -1i32
    }
    st[0] = st[0] + 1i32

    if gid > 0i32 {
      let _s1 = emit_inst(op, arg1, arg2, st, 5u8, gid * 2i32 + 1i32, 0i32)
    }
    return 1i32
  }

  if ch == 91u8 {
    // '[' character class
    st[0] = st[0] + 1i32
    parse_char_class(pat, plen, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
    if st[4] != 0i32 { return -1i32 }
    return 1i32
  }

  if ch == 46u8 {
    st[0] = st[0] + 1i32
    let _e = emit_inst(op, arg1, arg2, st, 1u8, 0i32, 0i32)
    return 1i32
  }

  if ch == 94u8 {
    st[0] = st[0] + 1i32
    let _e = emit_inst(op, arg1, arg2, st, 6u8, 0i32, 0i32)
    return 2i32 // assertion (cannot be quantified cleanly in standard style; allow or handle)
  }

  if ch == 36u8 {
    st[0] = st[0] + 1i32
    let _e = emit_inst(op, arg1, arg2, st, 7u8, 0i32, 0i32)
    return 2i32
  }

  if ch == 92u8 {
    // Escape sequence
    st[0] = st[0] + 1i32
    let pe: usize = st[0] as usize
    if pe >= plen || pe >= pat.len() {
      st[4] = -3i32
      return -1i32
    }
    let ec: u8 = pat[pe]
    if ec < 128u8 {
      st[0] = st[0] + 1i32
      if ec == 100u8 || ec == 68u8 || ec == 119u8 || ec == 87u8 || ec == 115u8 || ec == 83u8 {
        let cid: i32 = alloc_class(class_bits, ucls_meta, st)
        if cid < 0i32 { return -1i32 }
        let cidu: usize = cid as usize
        let mbase: usize = cidu * 4usize
        if ec == 100u8 { class_add_digit(class_bits, cidu, 0i32) }
        else if ec == 68u8 {
          class_add_digit(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = 1i32 }
        }
        else if ec == 119u8 { class_add_word(class_bits, cidu, 0i32) }
        else if ec == 87u8 {
          class_add_word(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = 2i32 }
        }
        else if ec == 115u8 { class_add_space(class_bits, cidu, 0i32) }
        else {
          class_add_space(class_bits, cidu, 1i32)
          if mbase + 3usize < ucls_meta.len() { ucls_meta[mbase + 3usize] = 4i32 }
        }
        let _e = emit_inst(op, arg1, arg2, st, 2u8, cid, 0i32)
        return 1i32
      }
      let lit: u8 = decode_escape_char(ec)
      let _e = emit_inst(op, arg1, arg2, st, 0u8, lit as i32, 0i32)
      return 1i32
    }
    let mut cp_len_box: [usize; 1] = [0usize]
    let cp: u32 = utf8_decode_at(pat, plen, pe, &mut cp_len_box[0..1])
    if cp_len_box[0] == 0usize {
      st[4] = -8i32
      return -1i32
    }
    st[0] = st[0] + (cp_len_box[0] as i32)
    let _e = emit_inst(op, arg1, arg2, st, 0u8, cp as i32, 0i32)
    return 1i32
  }

  if ch == 42u8 || ch == 43u8 || ch == 63u8 {
    // Nothing to repeat
    st[4] = -5i32
    return -1i32
  }

  if ch < 128u8 {
    // Literal ASCII byte
    st[0] = st[0] + 1i32
    let _e = emit_inst(op, arg1, arg2, st, 0u8, ch as i32, 0i32)
    return 1i32
  }

  // Literal multi-byte UTF-8 codepoint
  let mut cp_len_box: [usize; 1] = [0usize]
  let cp: u32 = utf8_decode_at(pat, plen, p, &mut cp_len_box[0..1])
  if cp_len_box[0] == 0usize {
    st[4] = -8i32
    return -1i32
  }
  st[0] = st[0] + (cp_len_box[0] as i32)
  let _e = emit_inst(op, arg1, arg2, st, 0u8, cp as i32, 0i32)
  return 1i32
}

fn starts_brace_quant(pat: &[u8], plen: usize, pos: usize) -> bool {
  if pos >= plen || pos >= pat.len() || pat[pos] != 123u8 { return false }
  let mut qi: usize = pos + 1usize
  let mut has_m: bool = false
  while qi < plen && qi < pat.len() {
    let cb: u8 = pat[qi]
    if cb >= 48u8 && cb <= 57u8 {
      has_m = true
      qi = qi + 1usize
    } else {
      break
    }
  }
  if !has_m { return false }
  if qi < plen && qi < pat.len() && pat[qi] == 44u8 {
    qi = qi + 1usize
    while qi < plen && qi < pat.len() {
      let cb2: u8 = pat[qi]
      if cb2 >= 48u8 && cb2 <= 57u8 {
        qi = qi + 1usize
      } else {
        break
      }
    }
  }
  return qi < plen && qi < pat.len() && pat[qi] == 125u8
}

fn copy_inst_slice(
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  st: &mut [i32], src_start: i32, src_len: i32
) -> i32
  requires(st.len() >= 6usize)
{
  let dst_start: i32 = st[1]
  if src_len <= 0i32 { return dst_start }
  if (dst_start as usize) + (src_len as usize) >= op.len() ||
     (dst_start as usize) + (src_len as usize) >= arg1.len() ||
     (dst_start as usize) + (src_len as usize) >= arg2.len() {
    st[4] = -10i32
    return -1i32
  }
  let delta: i32 = dst_start - src_start
  let mut k: i32 = 0i32
  while k < src_len {
    let su: usize = (src_start + k) as usize
    let du: usize = (dst_start + k) as usize
    if su < op.len() && du < op.len() && su < arg1.len() && du < arg1.len() && su < arg2.len() && du < arg2.len() {
      let opc: u8 = op[su]
      let mut a1: i32 = arg1[su]
      let mut a2: i32 = arg2[su]
      if opc == 4u8 {
        if a1 >= src_start { a1 = a1 + delta }
      } else if opc == 3u8 {
        if a1 >= src_start { a1 = a1 + delta }
        if a2 >= src_start { a2 = a2 + delta }
      }
      op[du] = opc
      arg1[du] = a1
      arg2[du] = a2
    }
    k = k + 1i32
  }
  st[1] = dst_start + src_len
  return dst_start
}

fn parse_concat(
  pat: &[u8], pat_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  class_bits: &mut [u64], ucls_meta: &mut [i32], ucls_ranges: &mut [u32], st: &mut [i32]
) -> ()
  requires(st.len() >= 6usize)
{
  let plen: usize = if pat_len <= pat.len() { pat_len } else { pat.len() }
  while st[4] == 0i32 && (st[0] as usize) < plen {
    let p0: usize = st[0] as usize
    if p0 >= pat.len() { break }
    let ch: u8 = pat[p0]
    if ch == 124u8 || ch == 41u8 {
      break
    }
    let atom_start: i32 = st[1]
    let kind: i32 = parse_atom(pat, plen, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
    if st[4] != 0i32 || kind <= 0i32 {
      return
    }
    // Check quantifier (*, +, ?, and optional lazy '?')
    let pq: usize = st[0] as usize
    if pq < plen && pq < pat.len() {
      let q: u8 = pat[pq]
      if q == 42u8 || q == 43u8 || q == 63u8 {
        if kind == 2i32 {
          // Quantifying anchor '^' or '$' is invalid in Python re
          st[4] = -5i32
          return
        }
        st[0] = st[0] + 1i32
        let mut lazy: i32 = 0i32
        let plaz: usize = st[0] as usize
        if plaz < plen && plaz < pat.len() {
          if pat[plaz] == 63u8 {
            lazy = 1i32
            st[0] = st[0] + 1i32
          }
        }
        // Reject stacked quantifiers like a** or a++
        let pq2: usize = st[0] as usize
        if pq2 < plen && pq2 < pat.len() {
          let q2: u8 = pat[pq2]
          if q2 == 42u8 || q2 == 43u8 || q2 == 63u8 || starts_brace_quant(pat, plen, pq2) {
            st[4] = -5i32
            return
          }
        }

        if q == 42u8 {
          // e* -> SPLIT(body, after); body; JMP(split); after
          let _sh = shift_insts_right1(op, arg1, arg2, st, atom_start)
          if st[4] != 0i32 { return }
          let jmp_pc: i32 = emit_inst(op, arg1, arg2, st, 4u8, atom_start, 0i32)
          if jmp_pc < 0i32 { return }
          let after_pc: i32 = st[1]
          let su: usize = atom_start as usize
          if su < op.len() && su < arg1.len() && su < arg2.len() {
            op[su] = 3u8
            if lazy == 0i32 {
              arg1[su] = atom_start + 1i32
              arg2[su] = after_pc
            } else {
              arg1[su] = after_pc
              arg2[su] = atom_start + 1i32
            }
          }
        } else if q == 43u8 {
          // e+ -> body; SPLIT(body, after); after
          let after_pc: i32 = st[1] + 1i32
          if lazy == 0i32 {
            let _e = emit_inst(op, arg1, arg2, st, 3u8, atom_start, after_pc)
          } else {
            let _e = emit_inst(op, arg1, arg2, st, 3u8, after_pc, atom_start)
          }
        } else {
          // e? -> SPLIT(body, after); body; after
          let _sh = shift_insts_right1(op, arg1, arg2, st, atom_start)
          if st[4] != 0i32 { return }
          let after_pc: i32 = st[1]
          let su: usize = atom_start as usize
          if su < op.len() && su < arg1.len() && su < arg2.len() {
            op[su] = 3u8
            if lazy == 0i32 {
              arg1[su] = atom_start + 1i32
              arg2[su] = after_pc
            } else {
              arg1[su] = after_pc
              arg2[su] = atom_start + 1i32
            }
          }
        }
      } else if q == 123u8 {
        // Bounded quantifier {m}, {m,}, {m,n} (with optional lazy '?')
        let mut qi: usize = pq + 1usize
        let mut min_r: i32 = 0i32
        let mut has_m: bool = false
        while qi < plen && qi < pat.len() {
          let cb: u8 = pat[qi]
          if cb >= 48u8 && cb <= 57u8 {
            if min_r <= 1000i32 { min_r = min_r * 10i32 + ((cb - 48u8) as i32) }
            has_m = true
            qi = qi + 1usize
          } else {
            break
          }
        }
        let mut valid_q: bool = has_m
        let mut max_r: i32 = min_r
        if valid_q && qi < plen && qi < pat.len() && pat[qi] == 44u8 {
          qi = qi + 1usize
          let mut has_n: bool = false
          let mut n_val: i32 = 0i32
          while qi < plen && qi < pat.len() {
            let cb2: u8 = pat[qi]
            if cb2 >= 48u8 && cb2 <= 57u8 {
              if n_val <= 1000i32 { n_val = n_val * 10i32 + ((cb2 - 48u8) as i32) }
              has_n = true
              qi = qi + 1usize
            } else {
              break
            }
          }
          if has_n { max_r = n_val } else { max_r = -1i32 }
        }
        if valid_q && qi < plen && qi < pat.len() && pat[qi] == 125u8 {
          qi = qi + 1usize
          if kind == 2i32 {
            st[4] = -5i32
            return
          }
          if min_r > 64i32 || max_r > 64i32 || (max_r >= 0i32 && max_r < min_r) {
            st[4] = -5i32
            return
          }
          let mut lazy_q: i32 = 0i32
          if qi < plen && qi < pat.len() && pat[qi] == 63u8 {
            lazy_q = 1i32
            qi = qi + 1usize
          }
          if qi < plen && qi < pat.len() {
            let q2b: u8 = pat[qi]
            if q2b == 42u8 || q2b == 43u8 || q2b == 63u8 || starts_brace_quant(pat, plen, qi) {
              st[4] = -5i32
              return
            }
          }
          st[0] = qi as i32
          let atom_len: i32 = st[1] - atom_start
          if min_r == 0i32 && max_r == 0i32 {
            st[1] = atom_start
          } else if min_r == 0i32 && max_r < 0i32 {
            // {0,} == *
            let _sh = shift_insts_right1(op, arg1, arg2, st, atom_start)
            if st[4] != 0i32 { return }
            let jmp_pc: i32 = emit_inst(op, arg1, arg2, st, 4u8, atom_start, 0i32)
            if jmp_pc < 0i32 { return }
            let after_pc: i32 = st[1]
            let su: usize = atom_start as usize
            if su < op.len() && su < arg1.len() && su < arg2.len() {
              op[su] = 3u8
              if lazy_q == 0i32 {
                arg1[su] = atom_start + 1i32
                arg2[su] = after_pc
              } else {
                arg1[su] = after_pc
                arg2[su] = atom_start + 1i32
              }
            }
          } else {
            let mut last_start: i32 = atom_start
            let mut ri: i32 = 1i32
            while ri < min_r {
              last_start = copy_inst_slice(op, arg1, arg2, st, atom_start, atom_len)
              if st[4] != 0i32 { return }
              ri = ri + 1i32
            }
            if max_r < 0i32 {
              // {m,} with m >= 1: m required copies + loop back on last copy
              let after_pc: i32 = st[1] + 1i32
              if lazy_q == 0i32 {
                let _e = emit_inst(op, arg1, arg2, st, 3u8, last_start, after_pc)
              } else {
                let _e = emit_inst(op, arg1, arg2, st, 3u8, after_pc, last_start)
              }
            } else if max_r > min_r {
              // {m,n}: emit (n - m) optional copies chained with SPLIT(..., after_pc)
              // If m == 0, the first copy already exists at atom_start and becomes optional.
              let mut split_pcs: [i32; 64] = [-1i32; 64]
              let mut sp_cnt: usize = 0usize
              let mut opt_start: i32 = 0i32
              if min_r == 0i32 {
                let _sh0 = shift_insts_right1(op, arg1, arg2, st, atom_start)
                if st[4] != 0i32 { return }
                let su0: usize = atom_start as usize
                if su0 < op.len() && su0 < arg1.len() && su0 < arg2.len() {
                  op[su0] = 3u8
                  if lazy_q == 0i32 {
                    arg1[su0] = atom_start + 1i32
                    arg2[su0] = -1i32
                  } else {
                    arg1[su0] = -1i32
                    arg2[su0] = atom_start + 1i32
                  }
                }
                if sp_cnt < split_pcs.len() { split_pcs[sp_cnt] = atom_start; sp_cnt = sp_cnt + 1usize }
                opt_start = 1i32
              }
              let mut oi: i32 = opt_start
              while oi < max_r - min_r {
                let sp_pc: i32 = emit_inst(op, arg1, arg2, st, 3u8, -1i32, -1i32)
                if sp_pc < 0i32 { return }
                let c_start: i32 = copy_inst_slice(op, arg1, arg2, st, if min_r == 0i32 { atom_start + 1i32 } else { atom_start }, atom_len)
                if st[4] != 0i32 { return }
                let spu: usize = sp_pc as usize
                if spu < arg1.len() && spu < arg2.len() {
                  if lazy_q == 0i32 {
                    arg1[spu] = c_start
                    arg2[spu] = -1i32
                  } else {
                    arg1[spu] = -1i32
                    arg2[spu] = c_start
                  }
                }
                if sp_cnt < split_pcs.len() { split_pcs[sp_cnt] = sp_pc; sp_cnt = sp_cnt + 1usize }
                oi = oi + 1i32
              }
              let end_pc_q: i32 = st[1]
              let mut pi: usize = 0usize
              while pi < sp_cnt {
                let spu2: usize = split_pcs[pi] as usize
                if spu2 < arg1.len() && spu2 < arg2.len() {
                  if lazy_q == 0i32 {
                    arg2[spu2] = end_pc_q
                  } else {
                    arg1[spu2] = end_pc_q
                  }
                }
                pi = pi + 1usize
              }
            }
          }
        }
      }
    }
  }
}

fn parse_alt(
  pat: &[u8], pat_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  class_bits: &mut [u64], ucls_meta: &mut [i32], ucls_ranges: &mut [u32], st: &mut [i32]
) -> ()
  requires(st.len() >= 6usize)
{
  let plen: usize = if pat_len <= pat.len() { pat_len } else { pat.len() }
  let mut branch_start: i32 = st[1]
  parse_concat(pat, plen, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
  if st[4] != 0i32 { return }

  let mut jmp_head: i32 = -1i32
  while st[4] == 0i32 && (st[0] as usize) < plen {
    let p0: usize = st[0] as usize
    if p0 >= pat.len() { break }
    if pat[p0] != 124u8 { break }
    st[0] = st[0] + 1i32
    // Turn current branch [branch_start .. st[1]) into SPLIT(branch_start+1, next_branch); branch; JMP(patch_chain)
    let _sh = shift_insts_right1(op, arg1, arg2, st, branch_start)
    if st[4] != 0i32 { return }
    let jmp_pc: i32 = emit_inst(op, arg1, arg2, st, 4u8, jmp_head, 0i32)
    if jmp_pc < 0i32 { return }
    jmp_head = jmp_pc
    let next_branch: i32 = st[1]
    let su: usize = branch_start as usize
    if su < op.len() && su < arg1.len() && su < arg2.len() {
      op[su] = 3u8
      arg1[su] = branch_start + 1i32
      arg2[su] = next_branch
    }
    branch_start = next_branch
    parse_concat(pat, plen, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
  }

  if st[4] != 0i32 { return }
  let after_pc: i32 = st[1]
  let mut cur: i32 = jmp_head
  while cur >= 0i32 {
    let cu: usize = cur as usize
    if cu >= arg1.len() { break }
    let prev: i32 = arg1[cu]
    arg1[cu] = after_pc
    cur = prev
  }
}

// Compile regex pattern into flat NFA arrays + prefilter metadata `pf`:
//   pf[0] = inst_len
//   pf[1] = num_groups
//   pf[2] = anchored_start (1 if must start at BOL)
//   pf[3] = can_match_empty (1 if empty string can match)
//   pf[4] = single_start_byte (-1 if not unique, else 0..255)
//   pf[5] = start_all_bytes (1 if all 256 bytes allowed)
//   pf[6] = prefix_len (0..8)
fn compile_regex(
  pat: &[u8], pat_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32],
  class_bits: &mut [u64], ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  pf: &mut [i32],
  start_bits: &mut [u64],
  prefix_bytes: &mut [u8],
  work_vis: &mut [u32],
  work_stk: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(prefix_bytes.len() >= 8usize)
{
  ucls_reset(ucls_meta)
  let mut inst_len: i32 = 0i32
  let mut num_groups: i32 = 0i32
  region r_st {
    let mut st = alloc<i32>(6usize) in r_st
    for si in 0usize..6usize { st[si] = 0i32 }
    // Emit SAVE 0 at pc=0
    let _s0 = emit_inst(op, arg1, arg2, st, 5u8, 0i32, 0i32)
    parse_alt(pat, pat_len, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, st)
    if st[4] != 0i32 {
      return st[4]
    }
    if (st[0] as usize) != pat_len {
      // Unmatched ')' or trailing unparsed token
      return -6i32
    }
    let _s1 = emit_inst(op, arg1, arg2, st, 5u8, 1i32, 0i32)
    let _m = emit_inst(op, arg1, arg2, st, 8u8, 0i32, 0i32)
    if st[4] != 0i32 {
      return st[4]
    }
    inst_len = st[1]
    num_groups = st[3]
  }
  pf[0] = inst_len
  pf[1] = num_groups

  // --- Analyze prefilter metadata (100% exact, zero false negatives) ---
  let mut i: usize = 0usize
  while i < (inst_len as usize) && i < work_vis.len() {
    if i < work_vis.len() {
      work_vis[i] = 0u32
    }
    i = i + 1usize
  }
  start_bits[0] = 0u64
  start_bits[1] = 0u64
  start_bits[2] = 0u64
  start_bits[3] = 0u64

  // 1. Check anchored_start (straight-line SAVE/JMP -> ASSERT_BOL)
  let mut anchored: i32 = 0i32
  let mut cur: i32 = 0i32
  let mut steps: i32 = 0i32
  while cur >= 0i32 && cur < inst_len && steps < 64i32 {
    let cu: usize = cur as usize
    if cu >= op.len() || cu >= arg1.len() { break }
    let opc: u8 = op[cu]
    if opc == 5u8 {
      cur = cur + 1i32
    } else if opc == 4u8 {
      cur = arg1[cu]
    } else if opc == 6u8 {
      anchored = 1i32
      break
    } else {
      break
    }
    steps = steps + 1i32
  }
  pf[2] = anchored

  // 2. Compute can_match_empty + start_bits via epsilon closure from pc=0
  let mut can_empty: i32 = 0i32
  let mut sp_stk: usize = 0usize
  if work_stk.len() > 0usize {
    work_stk[0] = 0i32
    sp_stk = 1usize
  }
  while sp_stk > 0usize {
    sp_stk = sp_stk - 1usize
    let pc: i32 = work_stk[sp_stk]
    if pc < 0i32 || pc >= inst_len { continue }
    let pcu: usize = pc as usize
    if pcu >= work_vis.len() || pcu >= op.len() || pcu >= arg1.len() || pcu >= arg2.len() { continue }
    if work_vis[pcu] != 0u32 { continue }
    work_vis[pcu] = 1u32
    let opc: u8 = op[pcu]
    if opc == 0u8 {
      let cp_i: i32 = arg1[pcu]
      if cp_i >= 0i32 && cp_i < 128i32 {
        let b: u8 = cp_i as u8
        let w: usize = ((b as usize) >> 6usize)
        if w < 4usize {
          start_bits[w] = start_bits[w] | (1u64 << ((b & 63u8) as u64))
        }
      } else {
        let all1_s: u64 = 18446744073709551615u64
        start_bits[0] = all1_s
        start_bits[1] = all1_s
        start_bits[2] = all1_s
        start_bits[3] = all1_s
      }
    } else if opc == 1u8 {
      // OP_ANY: all bytes except '\n' (10)
      let all1: u64 = 18446744073709551615u64
      start_bits[0] = start_bits[0] | (all1 ^ (1u64 << 10u64))
      start_bits[1] = all1
      start_bits[2] = all1
      start_bits[3] = all1
    } else if opc == 2u8 {
      let cid: usize = arg1[pcu] as usize
      let base: usize = cid * 4usize
      if base + 3usize < class_bits.len() {
        let mut cw: usize = 0usize
        while cw < 4usize {
          if base + cw < class_bits.len() {
            start_bits[cw] = start_bits[cw] | class_bits[base + cw]
          }
          cw = cw + 1usize
        }
      }
    } else if opc == 3u8 {
      if sp_stk + 2usize <= work_stk.len() {
        work_stk[sp_stk] = arg2[pcu]
        work_stk[sp_stk + 1usize] = arg1[pcu]
        sp_stk = sp_stk + 2usize
      }
    } else if opc == 4u8 {
      if sp_stk < work_stk.len() {
        work_stk[sp_stk] = arg1[pcu]
        sp_stk = sp_stk + 1usize
      }
    } else if opc == 5u8 || opc == 6u8 || opc == 7u8 {
      if sp_stk < work_stk.len() {
        work_stk[sp_stk] = pc + 1i32
        sp_stk = sp_stk + 1usize
      }
    } else if opc == 8u8 {
      can_empty = 1i32
    }
  }
  pf[3] = can_empty

  let all1: u64 = 18446744073709551615u64
  if start_bits[0] == all1 && start_bits[1] == all1 && start_bits[2] == all1 && start_bits[3] == all1 {
    pf[5] = 1i32
    pf[4] = -1i32
  } else {
    pf[5] = 0i32
    let total_bits: u64 = popcnt64(start_bits[0]) + popcnt64(start_bits[1]) + popcnt64(start_bits[2]) + popcnt64(start_bits[3])
    if total_bits == 1u64 {
      let mut sb: i32 = -1i32
      let mut w: usize = 0usize
      while w < 4usize {
        if start_bits[w] != 0u64 {
          sb = ((w * 64usize) + (ctz64(start_bits[w]) as usize)) as i32
          break
        }
        w = w + 1usize
      }
      pf[4] = sb
    } else {
      pf[4] = -1i32
    }
  }

  // 3. Extract exact literal prefix (linear OP_CHAR chain from pc=0 across SAVE/JMP only)
  let mut plen: usize = 0usize
  if anchored == 0i32 && can_empty == 0i32 {
    let mut pcur: i32 = 0i32
    let mut psteps: i32 = 0i32
    while pcur >= 0i32 && pcur < inst_len && psteps < 64i32 && plen < 8usize {
      let pu: usize = pcur as usize
      if pu >= op.len() || pu >= arg1.len() { break }
      let opc: u8 = op[pu]
      if opc == 5u8 {
        pcur = pcur + 1i32
      } else if opc == 4u8 {
        pcur = arg1[pu]
      } else if opc == 0u8 {
        if arg1[pu] < 0i32 || arg1[pu] >= 128i32 { break }
        prefix_bytes[plen] = arg1[pu] as u8
        plen = plen + 1usize
        pcur = pcur + 1i32
      } else {
        break
      }
      psteps = psteps + 1i32
    }
  }
  pf[6] = plen as i32
  // pf[7] = 1 when start_bits is strictly ASCII digits '0'..'9' (0x03ff000000000000)
  let digit_mask: u64 = 287948901175001088u64
  if start_bits[0] == digit_mask && start_bits[1] == 0u64 && start_bits[2] == 0u64 && start_bits[3] == 0u64 {
    pf[7] = 1i32
  } else {
    pf[7] = 0i32
  }
  return 0i32
}

// ---------- General <litA>.*<litB> / <litA>.*?<litB> Bytecode Recognizer ----------
// Used strictly for single-line ASCII boolean matching (grep-c) where only match
// existence matters. Returns true iff the compiled NFA is strictly equivalent to
// an unanchored non-empty ASCII literal prefix, followed by a non-newline .* or .*?
// loop, followed by a non-empty ASCII literal suffix and OP_MATCH.

fn skip_eps_linear(op: &[u8], arg1: &[i32], inst_len: i32, start_pc: i32) -> i32 {
  let mut pc: i32 = start_pc
  let mut steps: i32 = 0i32
  while steps < 32i32 {
    if pc < 0i32 || pc >= inst_len { return -1i32 }
    let pu: usize = pc as usize
    if pu >= op.len() || pu >= arg1.len() { return -1i32 }
    let opc: u8 = op[pu]
    if opc == 5u8 {
      pc = pc + 1i32
    } else if opc == 4u8 {
      pc = arg1[pu]
    } else {
      return pc
    }
    steps = steps + 1i32
  }
  return -1i32
}

fn match_dotstar_loop(op: &[u8], arg1: &[i32], arg2: &[i32], inst_len: i32, split_pc: i32) -> i32 {
  if split_pc < 0i32 || split_pc >= inst_len { return -1i32 }
  let su: usize = split_pc as usize
  if su >= op.len() || su >= arg1.len() || su >= arg2.len() { return -1i32 }
  if op[su] != 3u8 { return -1i32 }
  // Case A: greedy .* (arg1 -> OP_ANY -> JMP split_pc, arg2 -> exit)
  let a1: i32 = skip_eps_linear(op, arg1, inst_len, arg1[su])
  if a1 >= 0i32 && (a1 as usize) < op.len() && op[a1 as usize] == 1u8 {
    let back1: i32 = skip_eps_linear(op, arg1, inst_len, a1 + 1i32)
    if back1 == split_pc {
      return skip_eps_linear(op, arg1, inst_len, arg2[su])
    }
  }
  // Case B: lazy .*? (arg2 -> OP_ANY -> JMP split_pc, arg1 -> exit)
  let a2: i32 = skip_eps_linear(op, arg1, inst_len, arg2[su])
  if a2 >= 0i32 && (a2 as usize) < op.len() && op[a2 as usize] == 1u8 {
    let back2: i32 = skip_eps_linear(op, arg1, inst_len, a2 + 1i32)
    if back2 == split_pc {
      return skip_eps_linear(op, arg1, inst_len, arg1[su])
    }
  }
  return -1i32
}

fn collect_ascii_lit_chain(op: &[u8], arg1: &[i32], inst_len: i32, start_pc: i32, out_lit: &mut [u8], out_next_pc: &mut [i32]) -> usize {
  let mut cur: i32 = skip_eps_linear(op, arg1, inst_len, start_pc)
  let mut len: usize = 0usize
  let mut steps: i32 = 0i32
  while steps < 96i32 && cur >= 0i32 && cur < inst_len && len < out_lit.len() {
    let cu: usize = cur as usize
    if cu >= op.len() || cu >= arg1.len() { break }
    let opc: u8 = op[cu]
    if opc == 5u8 {
      cur = cur + 1i32
    } else if opc == 4u8 {
      cur = arg1[cu]
    } else if opc == 0u8 {
      let b: i32 = arg1[cu]
      if b < 0i32 || b >= 128i32 || b == 10i32 { return 0usize }
      out_lit[len] = b as u8
      len = len + 1usize
      cur = cur + 1i32
    } else {
      break
    }
    steps = steps + 1i32
  }
  if out_next_pc.len() >= 1usize {
    out_next_pc[0] = skip_eps_linear(op, arg1, inst_len, cur)
  }
  return len
}

fn detect_lit_dotstar_lit(
  op: &[u8], arg1: &[i32], arg2: &[i32], pf: &[i32],
  lit_a: &mut [u8], lit_b: &mut [u8], out_lens: &mut [usize]
) -> bool {
  if pf.len() < 8usize || out_lens.len() < 2usize { return false }
  if pf[2] != 0i32 || pf[3] != 0i32 { return false }
  let inst_len: i32 = pf[0]
  let mut nxt: [i32; 1] = [-1i32]
  let la_len: usize = collect_ascii_lit_chain(op, arg1, inst_len, 0i32, lit_a, &mut nxt[0..1])
  if la_len == 0usize || nxt[0] < 0i32 { return false }
  let after_ds: i32 = match_dotstar_loop(op, arg1, arg2, inst_len, nxt[0])
  if after_ds < 0i32 { return false }
  let mut end_pc: [i32; 1] = [-1i32]
  let lb_len: usize = collect_ascii_lit_chain(op, arg1, inst_len, after_ds, lit_b, &mut end_pc[0..1])
  if lb_len == 0usize || end_pc[0] < 0i32 || (end_pc[0] as usize) >= op.len() { return false }
  if op[end_pc[0] as usize] != 8u8 { return false }
  out_lens[0] = la_len
  out_lens[1] = lb_len
  return true
}

fn find_lit_swar(data: &[u8], start: usize, end: usize, lit: &[u8], lit_len: usize) -> usize {
  if lit_len == 1usize && lit.len() >= 1usize {
    return find_byte_swar(data, start, end, lit[0])
  }
  return find_prefix_swar(data, start, end, lit, lit_len)
}

fn match_lit_dotstar_lit(data: &[u8], line_len: usize, lit_a: &[u8], la_len: usize, lit_b: &[u8], lb_len: usize) -> i32 {
  let pa: usize = find_lit_swar(data, 0usize, line_len, lit_a, la_len)
  if pa < line_len && pa + la_len <= line_len {
    let pb: usize = find_lit_swar(data, pa + la_len, line_len, lit_b, lb_len)
    if pb < line_len { return 1i32 }
  }
  return 0i32
}

// ---------- Executor 0: General One-Pass Deterministic VM (Cox / RE2 One-Pass) ----------
// Compiles any provably unambiguous regex into a flat linear/disjoint-branch bytecode.
// Finds exact leftmost-first span AND all capture groups in a SINGLE O(N) pass with
// zero thread lists, zero visited arrays, and zero heap allocations.
// Falls back cleanly to Thompson NFA / PikeVM for any non-one-pass pattern.

fn onepass_class_is_digit(class_bits: &[u64], cid: usize) -> bool {
  let base: usize = cid * 4usize
  if base + 3usize >= class_bits.len() { return false }
  let digit_mask: u64 = 287948901175001088u64
  return class_bits[base] == digit_mask && class_bits[base + 1usize] == 0u64 && class_bits[base + 2usize] == 0u64 && class_bits[base + 3usize] == 0u64
}

fn onepass_first(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64], inst_len: i32,
  start_pc: i32, out_m: &mut [u64], vis: &mut [u32], stk: &mut [i32], gen: u32
) -> i32
  requires(out_m.len() >= 4usize)
{
  out_m[0] = 0u64
  out_m[1] = 0u64
  out_m[2] = 0u64
  out_m[3] = 0u64
  let mut can_match: i32 = 0i32
  let mut top: usize = 0usize
  if stk.len() == 0usize { return -1i32 }
  stk[0] = start_pc
  top = 1usize
  let all1: u64 = 18446744073709551615u64
  while top > 0usize {
    top = top - 1usize
    if top >= stk.len() { return -1i32 }
    let pc: i32 = stk[top]
    if pc < 0i32 || pc >= inst_len { continue }
    let pcu: usize = pc as usize
    if pcu >= vis.len() || pcu >= op.len() || pcu >= arg1.len() || pcu >= arg2.len() { return -1i32 }
    if vis[pcu] == gen { continue }
    vis[pcu] = gen
    let opc: u8 = op[pcu]
    if opc == 0u8 {
      let b: u8 = arg1[pcu] as u8
      let w: usize = ((b as usize) >> 6usize)
      if w < 4usize {
        out_m[w] = out_m[w] | (1u64 << ((b & 63u8) as u64))
      }
    } else if opc == 1u8 {
      out_m[0] = out_m[0] | (all1 ^ (1u64 << 10u64))
      out_m[1] = all1
      out_m[2] = all1
      out_m[3] = all1
    } else if opc == 2u8 {
      let base: usize = (arg1[pcu] as usize) * 4usize
      if base + 3usize < class_bits.len() {
        let mut cw: usize = 0usize
        while cw < 4usize {
          if base + cw < class_bits.len() {
            out_m[cw] = out_m[cw] | class_bits[base + cw]
          }
          cw = cw + 1usize
        }
      } else {
        return -1i32
      }
    } else if opc == 3u8 {
      if top + 2usize > stk.len() { return -1i32 }
      stk[top] = arg2[pcu]
      stk[top + 1usize] = arg1[pcu]
      top = top + 2usize
    } else if opc == 4u8 {
      if top >= stk.len() { return -1i32 }
      stk[top] = arg1[pcu]
      top = top + 1usize
    } else if opc == 5u8 {
      if top >= stk.len() { return -1i32 }
      stk[top] = pc + 1i32
      top = top + 1usize
    } else if opc == 6u8 || opc == 7u8 {
      // Keep anchors on the full NFA executor for exact multiline semantics
      return -1i32
    } else if opc == 8u8 {
      can_match = 1i32
    }
  }
  return can_match
}

#inline
fn mask256_has(masks: &[u64], mid: usize, b: u8) -> bool {
  let w: usize = mid * 4usize + ((b as usize) >> 6usize)
  if w < masks.len() {
    return (masks[w] & (1u64 << ((b & 63u8) as u64))) != 0u64
  }
  return false
}

// Returns 1 if regex is provably One-Pass (populates op1_* arrays), 0 otherwise.
fn onepass_try_compile(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64], pf: &[i32],
  op1_k: &mut [u8], op1_a: &mut [i32], op1_b: &mut [i32], op1_t: &mut [i32],
  op1_masks: &mut [u64], vis: &mut [u32], stk: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
{
  let inst_len: i32 = pf[0]
  let anchored: i32 = pf[2]
  let can_empty: i32 = pf[3]
  if inst_len <= 0i32 || inst_len > 256i32 { return 0i32 }
  if anchored != 0i32 || can_empty != 0i32 { return 0i32 }
  if inst_len as usize > op1_k.len() { return 0i32 }

  let mut mid_next: usize = 0usize
  let max_masks: usize = op1_masks.len() / 8usize
  let mut gen: u32 = 1u32
  region r_op {
  let mut fa = alloc<u64>(4usize) in r_op
  let mut fb = alloc<u64>(4usize) in r_op
  for fi in 0usize..4usize { fa[fi] = 0u64; fb[fi] = 0u64 }

  // Zero vis up to inst_len
  let mut zi: usize = 0usize
  while zi < (inst_len as usize) && zi < vis.len() {
    if zi < vis.len() {
      vis[zi] = 0u32
    }
    zi = zi + 1usize
  }

  let mut p: i32 = 0i32
  while p < inst_len {
    let pu: usize = p as usize
    if pu >= op.len() || pu >= arg1.len() || pu >= arg2.len() { return 0i32 }
    if pu >= op1_k.len() || pu >= op1_a.len() || pu >= op1_b.len() || pu >= op1_t.len() { return 0i32 }
    let opc: u8 = if pu < op.len() { op[pu] } else { return 0i32 }
    let a1_p: i32 = if pu < arg1.len() { arg1[pu] } else { return 0i32 }
    let a2_p: i32 = if pu < arg2.len() { arg2[pu] } else { return 0i32 }
    if pu < op1_b.len() { op1_b[pu] = 0i32 }
    if pu < op1_t.len() { op1_t[pu] = 0i32 }
    if opc == 0u8 {
      if pu < op1_k.len() { op1_k[pu] = 0u8 }
      if pu < op1_a.len() { op1_a[pu] = a1_p }
    } else if opc == 1u8 {
      if pu < op1_k.len() { op1_k[pu] = 1u8 }
      if pu < op1_a.len() { op1_a[pu] = 0i32 }
    } else if opc == 2u8 {
      let cid: usize = a1_p as usize
      let is_dig: bool = onepass_class_is_digit(class_bits, cid)
      // Check for greedy plus fusion: CLASS(cid) at p followed by SPLIT(p, next_p)
      let mut fused: i32 = 0i32
      let pu1: usize = pu + 1usize
      if p + 1i32 < inst_len && pu1 < op.len() && pu1 < arg1.len() && pu1 < arg2.len() {
        let op1_n: u8 = op[pu1]
        let a1_n: i32 = arg1[pu1]
        if op1_n == 3u8 && a1_n == p {
          let exit_pc: i32 = arg2[pu1]
          gen = gen + 1u32
          let cm_b: i32 = onepass_first(op, arg1, arg2, class_bits, inst_len, exit_pc, fb, vis, stk, gen)
          if cm_b >= 0i32 {
            let base: usize = cid * 4usize
            if base + 3usize < class_bits.len() {
              let mut ov: u64 = 0u64
              let mut cw: usize = 0usize
              while cw < 4usize {
                if base + cw < class_bits.len() {
                  ov = ov | (class_bits[base + cw] & fb[cw])
                }
                cw = cw + 1usize
              }
              if ov == 0u64 {
                if pu < op1_k.len() { op1_k[pu] = if is_dig { 8u8 } else { 9u8 } }
                if pu < op1_a.len() { op1_a[pu] = a1_p }
                if pu < op1_b.len() { op1_b[pu] = exit_pc }
                fused = 1i32
              }
            }
          }
        }
      }
      if fused == 0i32 {
        if pu < op1_k.len() { op1_k[pu] = if is_dig { 3u8 } else { 2u8 } }
        if pu < op1_a.len() { op1_a[pu] = a1_p }
      }
    } else if opc == 3u8 {
      let ta: i32 = a1_p
      let tb: i32 = a2_p
      gen = gen + 1u32
      let cm_a: i32 = onepass_first(op, arg1, arg2, class_bits, inst_len, ta, fa, vis, stk, gen)
      if cm_a < 0i32 { return 0i32 }
      gen = gen + 1u32
      let cm_b: i32 = onepass_first(op, arg1, arg2, class_bits, inst_len, tb, fb, vis, stk, gen)
      if cm_b < 0i32 { return 0i32 }
      // Strict one-pass soundness: disjoint first sets, and at most one branch can match EOF
      let ov: u64 = (fa[0] & fb[0]) | (fa[1] & fb[1]) | (fa[2] & fb[2]) | (fa[3] & fb[3])
      if ov != 0u64 { return 0i32 }
      if cm_a != 0i32 && cm_b != 0i32 { return 0i32 }
      if mid_next >= max_masks { return 0i32 }
      let ma_off: usize = (mid_next * 2usize) * 4usize
      let mb_off: usize = (mid_next * 2usize + 1usize) * 4usize
      let mut cw: usize = 0usize
      while cw < 4usize {
        if ma_off + cw < op1_masks.len() {
          op1_masks[ma_off + cw] = fa[cw]
        }
        if mb_off + cw < op1_masks.len() {
          op1_masks[mb_off + cw] = fb[cw]
        }
        cw = cw + 1usize
      }
      if pu < op1_k.len() { op1_k[pu] = 5u8 }
      if pu < op1_a.len() { op1_a[pu] = ta }
      if pu < op1_b.len() { op1_b[pu] = tb }
      // Pack cm_a/cm_b into high bits of op1_t
      if pu < op1_t.len() { op1_t[pu] = ((mid_next as i32) * 4i32) + (if cm_a != 0i32 { 1i32 } else { 0i32 }) + (if cm_b != 0i32 { 2i32 } else { 0i32 }) }
      mid_next = mid_next + 1usize
    } else if opc == 4u8 {
      if pu < op1_k.len() { op1_k[pu] = 6u8 }
      if pu < op1_a.len() { op1_a[pu] = a1_p }
    } else if opc == 5u8 {
      if pu < op1_k.len() { op1_k[pu] = 4u8 }
      if pu < op1_a.len() { op1_a[pu] = a1_p }
    } else if opc == 8u8 {
      if pu < op1_k.len() { op1_k[pu] = 7u8 }
      if pu < op1_a.len() { op1_a[pu] = 0i32 }
    } else {
      return 0i32
    }
    p = p + 1i32
  }
  }
  return 1i32
}

#inline
fn onepass_match_at(
  op1_k: &[u8], op1_a: &[i32], op1_b: &[i32], op1_t: &[i32],
  op1_masks: &[u64], class_bits: &[u64],
  text: &[u8], tlen: usize, start_sp: usize, num_slots: usize,
  caps: &mut [i32]
) -> i32 {
  let mut s: usize = 0usize
  while s < num_slots && s < caps.len() {
    if s < caps.len() {
      caps[s] = -1i32
    }
    s = s + 1usize
  }
  let lim: usize = if tlen <= text.len() { tlen } else { text.len() }
  let mut pc: usize = 0usize
  let mut sp: usize = start_sp
  while pc < op1_k.len() && pc < op1_a.len() && pc < op1_b.len() && pc < op1_t.len() {
    let k: u8 = op1_k[pc]
    if k == 0u8 {
      // OP1_CHAR
      if sp >= lim || text[sp] != (op1_a[pc] as u8) { return 0i32 }
      sp = sp + 1usize
      pc = pc + 1usize
    } else if k == 3u8 {
      // OP1_DIGIT
      if sp >= lim { return 0i32 }
      let b: u8 = text[sp]
      if b < 48u8 || b > 57u8 { return 0i32 }
      sp = sp + 1usize
      pc = pc + 1usize
    } else if k == 8u8 {
      // OP1_DIGIT_PLUS (fused greedy \d+ with provably disjoint exit)
      if sp >= lim { return 0i32 }
      let b0: u8 = text[sp]
      if b0 < 48u8 || b0 > 57u8 { return 0i32 }
      sp = sp + 1usize
      while sp < lim {
        let bx: u8 = text[sp]
        if bx < 48u8 || bx > 57u8 { break }
        sp = sp + 1usize
      }
      pc = op1_b[pc] as usize
    } else if k == 4u8 {
      // OP1_SAVE
      let sl: usize = op1_a[pc] as usize
      if sl < num_slots && sl < caps.len() {
        caps[sl] = sp as i32
      }
      pc = pc + 1usize
    } else if k == 5u8 {
      // OP1_SPLIT_DISJOINT
      let meta: i32 = op1_t[pc]
      let mid: usize = (meta / 4i32) as usize
      if sp < lim {
        let b: u8 = text[sp]
        if mask256_has(op1_masks, mid * 2usize, b) {
          pc = op1_a[pc] as usize
        } else if mask256_has(op1_masks, mid * 2usize + 1usize, b) {
          pc = op1_b[pc] as usize
        } else if (meta & 1i32) != 0i32 {
          pc = op1_a[pc] as usize
        } else if (meta & 2i32) != 0i32 {
          pc = op1_b[pc] as usize
        } else {
          return 0i32
        }
      } else {
        if (meta & 1i32) != 0i32 {
          pc = op1_a[pc] as usize
        } else if (meta & 2i32) != 0i32 {
          pc = op1_b[pc] as usize
        } else {
          return 0i32
        }
      }
    } else if k == 2u8 {
      // OP1_CLASS
      if sp >= lim || !class_has_bit(class_bits, op1_a[pc] as usize, text[sp]) { return 0i32 }
      sp = sp + 1usize
      pc = pc + 1usize
    } else if k == 9u8 {
      // OP1_CLASS_PLUS (fused greedy [class]+ with provably disjoint exit)
      let cid: usize = op1_a[pc] as usize
      if sp >= lim || !class_has_bit(class_bits, cid, text[sp]) { return 0i32 }
      sp = sp + 1usize
      while sp < lim && class_has_bit(class_bits, cid, text[sp]) {
        sp = sp + 1usize
      }
      pc = op1_b[pc] as usize
    } else if k == 1u8 {
      // OP1_ANY
      if sp >= lim || text[sp] == 10u8 { return 0i32 }
      sp = sp + 1usize
      pc = pc + 1usize
    } else if k == 6u8 {
      // OP1_JMP
      pc = op1_a[pc] as usize
    } else if k == 7u8 {
      // OP1_MATCH
      return 1i32
    } else {
      return 0i32
    }
  }
  return 0i32
}

#inline
fn onepass_find_first(
  op1_k: &[u8], op1_a: &[i32], op1_b: &[i32], op1_t: &[i32],
  op1_masks: &[u64], class_bits: &[u64],
  pf: &[i32], start_bits: &[u64], prefix_bytes: &[u8],
  text: &[u8], text_len: usize, search_from: usize, num_slots: usize,
  caps: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
{
  let tlen: usize = if text_len <= text.len() { text_len } else { text.len() }
  if search_from >= tlen { return 0i32 }
  let single_sb: i32 = pf[4]
  let all_sb: i32 = pf[5]
  let prefix_len: usize = pf[6] as usize
  let digit_only: i32 = pf[7]
  let s0: u64 = start_bits[0]
  let s1: u64 = start_bits[1]
  let s2: u64 = start_bits[2]
  let s3: u64 = start_bits[3]

  let mut sp: usize = search_from
  while sp < tlen {
    if prefix_len >= 2usize {
      sp = find_prefix_swar(text, sp, tlen, prefix_bytes, prefix_len)
      if sp >= tlen { return 0i32 }
    } else if single_sb >= 0i32 {
      sp = find_byte_swar(text, sp, tlen, single_sb as u8)
      if sp >= tlen { return 0i32 }
    } else if digit_only != 0i32 {
      while sp < tlen {
        if sp >= text.len() { break }
        let bd: u8 = text[sp]
        if bd >= 48u8 && bd <= 57u8 { break }
        sp = sp + 1usize
      }
      if sp >= tlen { return 0i32 }
    } else if all_sb == 0i32 {
      while sp < tlen {
        if sp >= text.len() { break }
        let b0: u8 = text[sp]
        let w0: usize = ((b0 as usize) >> 6usize)
        let word: u64 = if w0 == 0usize { s0 } else if w0 == 1usize { s1 } else if w0 == 2usize { s2 } else { s3 }
        if (word & (1u64 << ((b0 & 63u8) as u64))) != 0u64 { break }
        sp = sp + 1usize
      }
      if sp >= tlen { return 0i32 }
    }
    if onepass_match_at(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, text, tlen, sp, num_slots, caps) != 0i32 {
      return 1i32
    }
    sp = sp + 1usize
  }
  return 0i32
}

// ---------- Executor 1: Captureless Thompson NFA Span Engine ----------
// Returns 1 if matched (writes best_span[0]=start, best_span[1]=end), 0 if no match.
// Strictly O(M * N) worst-case, exact leftmost-first semantics.

#inline
fn add_thread_span(
  op: &[u8], arg1: &[i32], arg2: &[i32], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, multiline: i32,
  pc_init: i32, start_pos: i32,
  list_pc: &mut [i32], list_st: &mut [i32], list_len: &mut [usize],
  vis: &mut [u32], gen: u32,
  stk_pc: &mut [i32]
) -> () {
  // Fast path: direct consuming or MATCH instruction skips the epsilon stack entirely
  if pc_init >= 0i32 && pc_init < inst_len {
    let p0: usize = pc_init as usize
    if p0 < op.len() && p0 < vis.len() {
      let opc0: u8 = op[p0]
      if opc0 <= 2u8 || opc0 == 8u8 {
        if vis[p0] != gen {
          vis[p0] = gen
          let cur_n: usize = list_len[0]
          if cur_n < list_pc.len() && cur_n < list_st.len() {
            list_pc[cur_n] = pc_init
            list_st[cur_n] = start_pos
            list_len[0] = cur_n + 1usize
          }
        }
        return
      }
    }
  }

  let mut top: usize = 0usize
  if stk_pc.len() > 0usize {
    stk_pc[0] = pc_init
    top = 1usize
  }
  while top > 0usize {
    top = top - 1usize
    let pc: i32 = stk_pc[top]
    if pc < 0i32 || pc >= inst_len { continue }
    let pcu: usize = pc as usize
    if pcu >= vis.len() || pcu >= op.len() || pcu >= arg1.len() || pcu >= arg2.len() { continue }
    if vis[pcu] == gen { continue }
    vis[pcu] = gen

    let opc: u8 = op[pcu]
    if opc == 3u8 {
      // SPLIT: push low-priority arg2 first, then high-priority arg1
      if top + 2usize <= stk_pc.len() {
        stk_pc[top] = arg2[pcu]
        stk_pc[top + 1usize] = arg1[pcu]
        top = top + 2usize
      }
    } else if opc == 4u8 {
      // JMP
      if top < stk_pc.len() {
        stk_pc[top] = arg1[pcu]
        top = top + 1usize
      }
    } else if opc == 5u8 {
      // SAVE (ignored in span-only pass)
      if top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        top = top + 1usize
      }
    } else if opc == 6u8 {
      // ASSERT_BOL '^'
      let ok_bol: bool = (sp == 0usize) || (multiline != 0i32 && sp <= text_len && sp <= text.len() && text[sp - 1usize] == 10u8)
      if ok_bol && top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        top = top + 1usize
      }
    } else if opc == 7u8 {
      // ASSERT_EOL '$'
      let ok_eol: bool = (sp == text_len) || (multiline != 0i32 && sp < text_len && sp < text.len() && text[sp] == 10u8)
      if ok_eol && top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        top = top + 1usize
      }
    } else {
      // Consuming state (CHAR, ANY, CLASS) or MATCH
      let cur_n: usize = list_len[0]
      if cur_n < list_pc.len() && cur_n < list_st.len() {
        list_pc[cur_n] = pc
        list_st[cur_n] = start_pos
        list_len[0] = cur_n + 1usize
      }
    }
  }
}

#inline
fn step_span_list(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, multiline: i32,
  cur_pc: &[i32], cur_st: &[i32], cur_n: usize,
  nxt_pc: &mut [i32], nxt_st: &mut [i32], nlen_arr: &mut [usize],
  vis: &mut [u32], gen_c: u32, stk_pc: &mut [i32],
  best_span: &mut [i32]
) -> i32 {
  let has_byte: bool = sp < text_len && sp < text.len()
  let b: u8 = if has_byte { text[sp] } else { 0u8 }
  let mut found_now: i32 = 0i32
  let mut ti: usize = 0usize
  while ti < cur_n && ti < cur_pc.len() && ti < cur_st.len() {
    let pc: i32 = cur_pc[ti]
    let st_pos: i32 = cur_st[ti]
    let pcu: usize = pc as usize
    if pcu >= op.len() || pcu >= arg1.len() { break }
    let opc: u8 = op[pcu]
    if opc == 8u8 {
      best_span[0] = st_pos
      best_span[1] = sp as i32
      found_now = 1i32
      break
    }
    if has_byte {
      let mut matched: bool = false
      if opc == 0u8 {
        matched = b == (arg1[pcu] as u8)
      } else if opc == 1u8 {
        matched = b != 10u8
      } else if opc == 2u8 {
        matched = class_has_bit(class_bits, arg1[pcu] as usize, b)
      }
      if matched {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, sp + 1usize, multiline, pc + 1i32, st_pos, nxt_pc, nxt_st, nlen_arr, vis, gen_c, stk_pc)
      }
    }
    ti = ti + 1usize
  }
  return found_now
}

fn nfa_find_span(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  pf: &[i32], start_bits: &[u64], prefix_bytes: &[u8],
  text: &[u8], text_len: usize, search_from: usize, multiline: i32, anchored_only: i32,
  c_pc: &mut [i32], c_st: &mut [i32],
  n_pc: &mut [i32], n_st: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  stk_pc: &mut [i32],
  best_span: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(gen_box.len() >= 1usize)
  requires(best_span.len() >= 2usize)
{
  let inst_len: i32 = pf[0]
  let anchored_start: i32 = pf[2]
  let can_empty: i32 = pf[3]
  let single_sb: i32 = pf[4]
  let all_sb: i32 = pf[5]
  let prefix_len: usize = pf[6] as usize

  let tlen: usize = if text_len <= text.len() { text_len } else { text.len() }
  if search_from > tlen { return 0i32 }
  if anchored_start != 0i32 && multiline == 0i32 && search_from > 0usize {
    return 0i32
  }

  let mut clen_arr: [usize; 1] = [0usize]
  let mut nlen_arr: [usize; 1] = [0usize]
  let mut found: i32 = 0i32

  let mut sp: usize = search_from
  let mut cur_is_a: i32 = 1i32
  let mut gen_c: u32 = gen_box[0]

  while sp <= tlen {
    // Fast prefilter skip when no active threads and no match yet
    if clen_arr[0] == 0usize && found == 0i32 {
      if anchored_only != 0i32 && sp > search_from {
        break
      }
      if anchored_start != 0i32 {
        if multiline == 0i32 {
          if sp > 0usize { break }
        } else {
          if sp > 0usize && sp <= text.len() && text[sp - 1usize] != 10u8 {
            while sp < tlen {
              if sp >= text.len() { break }
              if text[sp] == 10u8 { break }
              sp = sp + 1usize
            }
            if sp < tlen {
              sp = sp + 1usize
            } else {
              break
            }
          }
        }
      } else if can_empty == 0i32 && anchored_only == 0i32 {
        if sp == tlen { break }
        if prefix_len >= 2usize {
          let hit_sp: usize = find_prefix_swar(text, sp, tlen, prefix_bytes, prefix_len)
          if hit_sp >= tlen { break }
          sp = hit_sp
        } else if single_sb >= 0i32 {
          let sb: u8 = single_sb as u8
          sp = find_byte_swar(text, sp, tlen, sb)
          if sp >= tlen { break }
        } else if all_sb == 0i32 {
          let s0: u64 = start_bits[0]
          let s1: u64 = start_bits[1]
          let s2: u64 = start_bits[2]
          let s3: u64 = start_bits[3]
          while sp < tlen {
            if sp >= text.len() { break }
            let b0: u8 = text[sp]
            let w0: usize = ((b0 as usize) >> 6usize)
            let word: u64 = if w0 == 0usize { s0 } else if w0 == 1usize { s1 } else if w0 == 2usize { s2 } else { s3 }
            if (word & (1u64 << ((b0 & 63u8) as u64))) != 0u64 {
              break
            }
            sp = sp + 1usize
          }
          if sp >= tlen { break }
        }
      }
    }

    // Seed start state at sp if no match found yet
    if found == 0i32 && (anchored_only == 0i32 || sp == search_from) {
      if clen_arr[0] == 0usize {
        gen_c = gen_c + 1u32
        if gen_c == 0u32 {
          let mut zi: usize = 0usize
          while zi < (inst_len as usize) && zi < vis.len() {
            if zi < vis.len() { vis[zi] = 0u32 }
            zi = zi + 1usize
          }
          gen_c = 1u32
        }
      }
      if cur_is_a != 0i32 {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, sp as i32, c_pc, c_st, &mut clen_arr[0..1], vis, gen_c, stk_pc)
      } else {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, sp as i32, n_pc, n_st, &mut clen_arr[0..1], vis, gen_c, stk_pc)
      }
    }

    let cur_n: usize = clen_arr[0]
    if cur_n == 0usize {
      if found != 0i32 || anchored_only != 0i32 { break }
      sp = sp + 1usize
      continue
    }

    // Prepare next list generation
    gen_c = gen_c + 1u32
    if gen_c == 0u32 {
      let mut zi: usize = 0usize
      while zi < (inst_len as usize) && zi < vis.len() {
        if zi < vis.len() { vis[zi] = 0u32 }
        zi = zi + 1usize
      }
      gen_c = 1u32
    }
    nlen_arr[0] = 0usize

    let hit_now: i32 = if cur_is_a != 0i32 {
      step_span_list(op, arg1, arg2, class_bits, inst_len, text, text_len, sp, multiline, c_pc, c_st, cur_n, n_pc, n_st, &mut nlen_arr[0..1], vis, gen_c, stk_pc, best_span)
    } else {
      step_span_list(op, arg1, arg2, class_bits, inst_len, text, text_len, sp, multiline, n_pc, n_st, cur_n, c_pc, c_st, &mut nlen_arr[0..1], vis, gen_c, stk_pc, best_span)
    }
    if hit_now != 0i32 {
      found = 1i32
    }

    clen_arr[0] = nlen_arr[0]
    cur_is_a = 1i32 - cur_is_a
    if clen_arr[0] == 0usize && found != 0i32 {
      break
    }
    sp = sp + 1usize
  }

  gen_box[0] = gen_c
  return found
}

// ---------- Executor 2: Full-Capture PikeVM ----------
// Tracks exact leftmost-first capture group slots (up to 16 groups = 32 slots).
// Uses iterative DFS with undo entries so zero heap allocation occurs per step.

#inline
fn add_thread_caps(
  op: &[u8], arg1: &[i32], arg2: &[i32], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, multiline: i32,
  pc_init: i32, num_slots: usize,
  src_caps: &[i32], src_off: usize,
  list_pc: &mut [i32], list_caps: &mut [i32], list_len: &mut [usize],
  vis: &mut [u32], gen: u32,
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32]
) -> () {
  let mut k: usize = 0usize
  while k < num_slots && k < work_caps.len() {
    work_caps[k] = src_caps[src_off + k]
    k = k + 1usize
  }

  let mut top: usize = 0usize
  if stk_pc.len() > 0usize {
    stk_pc[0] = pc_init
    stk_kind[0] = 0u8
    top = 1usize
  }

  while top > 0usize {
    top = top - 1usize
    let kind: u8 = stk_kind[top]
    if kind == 1u8 {
      // Undo SAVE slot
      let sl: usize = stk_slot[top] as usize
      if sl < work_caps.len() {
        work_caps[sl] = stk_old[top]
      }
      continue
    }

    let pc: i32 = stk_pc[top]
    if pc < 0i32 || pc >= inst_len { continue }
    let pcu: usize = pc as usize
    if pcu >= vis.len() { continue }
    if vis[pcu] == gen { continue }
    vis[pcu] = gen

    let opc: u8 = op[pcu]
    if opc == 3u8 {
      if top + 2usize <= stk_pc.len() {
        stk_pc[top] = arg2[pcu]
        stk_kind[top] = 0u8
        stk_pc[top + 1usize] = arg1[pcu]
        stk_kind[top + 1usize] = 0u8
        top = top + 2usize
      }
    } else if opc == 4u8 {
      if top < stk_pc.len() {
        stk_pc[top] = arg1[pcu]
        stk_kind[top] = 0u8
        top = top + 1usize
      }
    } else if opc == 5u8 {
      let sl: i32 = arg1[pcu]
      let slu: usize = sl as usize
      if slu < num_slots && slu < work_caps.len() && top + 2usize <= stk_pc.len() {
        stk_kind[top] = 1u8
        stk_slot[top] = sl
        stk_old[top] = work_caps[slu]
        work_caps[slu] = sp as i32
        stk_pc[top + 1usize] = pc + 1i32
        stk_kind[top + 1usize] = 0u8
        top = top + 2usize
      } else if top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        stk_kind[top] = 0u8
        top = top + 1usize
      }
    } else if opc == 6u8 {
      let ok_bol: bool = (sp == 0usize) || (multiline != 0i32 && sp <= text_len && text[sp - 1usize] == 10u8)
      if ok_bol && top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        stk_kind[top] = 0u8
        top = top + 1usize
      }
    } else if opc == 7u8 {
      let ok_eol: bool = (sp == text_len) || (multiline != 0i32 && sp < text_len && text[sp] == 10u8)
      if ok_eol && top < stk_pc.len() {
        stk_pc[top] = pc + 1i32
        stk_kind[top] = 0u8
        top = top + 1usize
      }
    } else {
      let cur_n: usize = list_len[0]
      let dst_off: usize = cur_n * 32usize
      if cur_n < list_pc.len() && dst_off + num_slots <= list_caps.len() {
        list_pc[cur_n] = pc
        let mut c: usize = 0usize
        while c < num_slots {
          list_caps[dst_off + c] = work_caps[c]
          c = c + 1usize
        }
        list_len[0] = cur_n + 1usize
      }
    }
  }
}

#inline
fn step_caps_list(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, end_lim: usize, multiline: i32, num_slots: usize,
  cur_pc: &[i32], cur_caps: &[i32], cur_n: usize,
  nxt_pc: &mut [i32], nxt_caps: &mut [i32], nlen_arr: &mut [usize],
  vis: &mut [u32], gen_c: u32,
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32 {
  let has_byte: bool = sp < end_lim && sp < text.len()
  let b: u8 = if has_byte { text[sp] } else { 0u8 }
  let mut found_now: i32 = 0i32
  let mut ti: usize = 0usize
  while ti < cur_n && ti < cur_pc.len() {
    let pc: i32 = cur_pc[ti]
    let pcu: usize = pc as usize
    if pcu >= op.len() || pcu >= arg1.len() { break }
    let opc: u8 = op[pcu]
    let coff: usize = ti * 32usize
    if opc == 8u8 {
      let mut s: usize = 0usize
      while s < num_slots && s < out_caps.len() && coff + s < cur_caps.len() {
        out_caps[s] = cur_caps[coff + s]
        s = s + 1usize
      }
      found_now = 1i32
      break
    }
    if has_byte {
      let mut matched: bool = false
      if opc == 0u8 {
        matched = b == (arg1[pcu] as u8)
      } else if opc == 1u8 {
        matched = b != 10u8
      } else if opc == 2u8 {
        matched = class_has_bit(class_bits, arg1[pcu] as usize, b)
      }
      if matched {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, sp + 1usize, multiline, pc + 1i32, num_slots, cur_caps, coff, nxt_pc, nxt_caps, nlen_arr, vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      }
    }
    ti = ti + 1usize
  }
  return found_now
}

fn pike_find_captures(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  pf: &[i32],
  text: &[u8], text_len: usize, search_from: usize, limit_end: usize, multiline: i32, anchored_only: i32,
  c_pc: &mut [i32], c_caps: &mut [i32],
  n_pc: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
{
  let inst_len: i32 = pf[0]
  let num_groups: usize = pf[1] as usize
  let num_slots: usize = (num_groups + 1usize) * 2usize
  let end_lim: usize = if limit_end <= text_len { limit_end } else { text_len }

  let mut init_caps: [i32; 32] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]
  let mut clen_arr: [usize; 1] = [0usize]
  let mut nlen_arr: [usize; 1] = [0usize]
  let mut found: i32 = 0i32
  let mut cur_is_a: i32 = 1i32
  let mut gen_c: u32 = gen_box[0]

  let mut sp: usize = search_from
  while sp <= end_lim {
    if found == 0i32 && (anchored_only == 0i32 || sp == search_from) {
      if clen_arr[0] == 0usize {
        gen_c = gen_c + 1u32
        if gen_c == 0u32 {
          let mut zi: usize = 0usize
          while zi < (inst_len as usize) && zi < vis.len() {
            if zi < vis.len() { vis[zi] = 0u32 }
            zi = zi + 1usize
          }
          gen_c = 1u32
        }
      }
      if cur_is_a != 0i32 {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, num_slots, &init_caps[0..32], 0usize, c_pc, c_caps, &mut clen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      } else {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, num_slots, &init_caps[0..32], 0usize, n_pc, n_caps, &mut clen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      }
    }

    let cur_n: usize = clen_arr[0]
    if cur_n == 0usize {
      if found != 0i32 || anchored_only != 0i32 { break }
      sp = sp + 1usize
      continue
    }

    gen_c = gen_c + 1u32
    if gen_c == 0u32 {
      let mut zi: usize = 0usize
      while zi < (inst_len as usize) && zi < vis.len() {
        if zi < vis.len() { vis[zi] = 0u32 }
        zi = zi + 1usize
      }
      gen_c = 1u32
    }
    nlen_arr[0] = 0usize

    let hit_now: i32 = if cur_is_a != 0i32 {
      step_caps_list(op, arg1, arg2, class_bits, inst_len, text, text_len, sp, end_lim, multiline, num_slots, c_pc, c_caps, cur_n, n_pc, n_caps, &mut nlen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps)
    } else {
      step_caps_list(op, arg1, arg2, class_bits, inst_len, text, text_len, sp, end_lim, multiline, num_slots, n_pc, n_caps, cur_n, c_pc, c_caps, &mut nlen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps)
    }
    if hit_now != 0i32 {
      found = 1i32
    }

    clen_arr[0] = nlen_arr[0]
    cur_is_a = 1i32 - cur_is_a
    if clen_arr[0] == 0usize && found != 0i32 {
      break
    }
    sp = sp + 1usize
  }

  gen_box[0] = gen_c
  return found
}

// Unified fast find_first: uses prefiltered span NFA, then anchored capture PikeVM only on match!
fn regex_find_first(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  pf: &[i32], start_bits: &[u64], prefix_bytes: &[u8],
  text: &[u8], text_len: usize, search_from: usize, multiline: i32, need_caps: i32,
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  c_caps: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(gen_box.len() >= 1usize)
  requires(out_caps.len() >= 2usize)
{
  out_caps[0] = -1i32
  out_caps[1] = -1i32
  let hit: i32 = nfa_find_span(
    op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
    text, text_len, search_from, multiline, 0i32,
    c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, out_caps
  )
  if hit == 0i32 { return 0i32 }
  if need_caps == 0i32 || pf[1] == 0i32 {
    return 1i32
  }
  let ms: usize = out_caps[0] as usize
  let me: usize = out_caps[1] as usize
  return pike_find_captures(
    op, arg1, arg2, class_bits, pf,
    text, text_len, ms, me, multiline, 1i32,
    c_pc, c_caps, n_pc, n_caps, vis, gen_box,
    work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps
  )
}

// ---------- UTF-8 Codepoint Thompson NFA / PikeVM Executors ----------
// Steps strictly codepoint-by-codepoint (1..4 UTF-8 bytes per step) so every
// consuming instruction (OP_CHAR, OP_ANY, OP_CLASS) advances by exactly 1 scalar
// value while preserving exact UTF-8 byte offsets and O(M * N) worst-case time.

#inline
fn step_span_list_utf8(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  ucls_meta: &[i32], ucls_ranges: &[u32], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, next_sp: usize, has_cp: bool, cp: u32, multiline: i32,
  cur_pc: &[i32], cur_st: &[i32], cur_n: usize,
  nxt_pc: &mut [i32], nxt_st: &mut [i32], nlen_arr: &mut [usize],
  vis: &mut [u32], gen_c: u32, stk_pc: &mut [i32],
  best_span: &mut [i32]
) -> i32 {
  let mut found_now: i32 = 0i32
  let mut ti: usize = 0usize
  while ti < cur_n && ti < cur_pc.len() && ti < cur_st.len() {
    let pc: i32 = cur_pc[ti]
    let st_pos: i32 = cur_st[ti]
    let pcu: usize = pc as usize
    if pcu >= op.len() || pcu >= arg1.len() { break }
    let opc: u8 = op[pcu]
    if opc == 8u8 {
      best_span[0] = st_pos
      best_span[1] = sp as i32
      found_now = 1i32
      break
    }
    if has_cp {
      let mut matched: bool = false
      if opc == 0u8 {
        matched = (cp as i32) == arg1[pcu]
      } else if opc == 1u8 {
        matched = cp != 10u32
      } else if opc == 2u8 {
        matched = class_has_cp(class_bits, ucls_meta, ucls_ranges, arg1[pcu] as usize, cp)
      }
      if matched {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, next_sp, multiline, pc + 1i32, st_pos, nxt_pc, nxt_st, nlen_arr, vis, gen_c, stk_pc)
      }
    }
    ti = ti + 1usize
  }
  return found_now
}

fn nfa_find_span_utf8(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  ucls_meta: &[i32], ucls_ranges: &[u32],
  pf: &[i32],
  text: &[u8], text_len: usize, search_from: usize, multiline: i32, anchored_only: i32,
  c_pc: &mut [i32], c_st: &mut [i32],
  n_pc: &mut [i32], n_st: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  stk_pc: &mut [i32],
  best_span: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
  requires(best_span.len() >= 2usize)
{
  let inst_len: i32 = pf[0]
  let anchored_start: i32 = pf[2]
  let tlen: usize = if text_len <= text.len() { text_len } else { text.len() }
  if search_from > tlen { return 0i32 }
  if anchored_start != 0i32 && multiline == 0i32 && search_from > 0usize {
    return 0i32
  }

  let mut clen_arr: [usize; 1] = [0usize]
  let mut nlen_arr: [usize; 1] = [0usize]
  let mut cp_len_box: [usize; 1] = [0usize]
  let mut found: i32 = 0i32
  let mut sp: usize = search_from
  let mut cur_is_a: i32 = 1i32
  let mut gen_c: u32 = gen_box[0]

  while sp <= tlen {
    if found == 0i32 && (anchored_only == 0i32 || sp == search_from) {
      if clen_arr[0] == 0usize {
        gen_c = gen_c + 1u32
        if gen_c == 0u32 {
          let mut zi: usize = 0usize
          while zi < (inst_len as usize) && zi < vis.len() {
            if zi < vis.len() { vis[zi] = 0u32 }
            zi = zi + 1usize
          }
          gen_c = 1u32
        }
      }
      if cur_is_a != 0i32 {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, sp as i32, c_pc, c_st, &mut clen_arr[0..1], vis, gen_c, stk_pc)
      } else {
        add_thread_span(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, sp as i32, n_pc, n_st, &mut clen_arr[0..1], vis, gen_c, stk_pc)
      }
    }

    let has_cp: bool = sp < tlen
    let cp: u32 = if has_cp { utf8_decode_at(text, tlen, sp, &mut cp_len_box[0..1]) } else { 0u32 }
    let step_len: usize = if has_cp {
      if cp_len_box[0] > 0usize { cp_len_box[0] } else { 1usize }
    } else { 1usize }
    let next_sp: usize = sp + step_len

    let cur_n: usize = clen_arr[0]
    if cur_n == 0usize {
      if found != 0i32 || anchored_only != 0i32 { break }
      if !has_cp { break }
      sp = next_sp
      continue
    }

    gen_c = gen_c + 1u32
    if gen_c == 0u32 {
      let mut zi: usize = 0usize
      while zi < (inst_len as usize) && zi < vis.len() {
        if zi < vis.len() { vis[zi] = 0u32 }
        zi = zi + 1usize
      }
      gen_c = 1u32
    }
    nlen_arr[0] = 0usize

    let hit_now: i32 = if cur_is_a != 0i32 {
      step_span_list_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, inst_len, text, text_len, sp, next_sp, has_cp, cp, multiline, c_pc, c_st, cur_n, n_pc, n_st, &mut nlen_arr[0..1], vis, gen_c, stk_pc, best_span)
    } else {
      step_span_list_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, inst_len, text, text_len, sp, next_sp, has_cp, cp, multiline, n_pc, n_st, cur_n, c_pc, c_st, &mut nlen_arr[0..1], vis, gen_c, stk_pc, best_span)
    }
    if hit_now != 0i32 {
      found = 1i32
    }

    clen_arr[0] = nlen_arr[0]
    cur_is_a = 1i32 - cur_is_a
    if clen_arr[0] == 0usize && found != 0i32 {
      break
    }
    if !has_cp { break }
    sp = next_sp
  }

  gen_box[0] = gen_c
  return found
}

#inline
fn step_caps_list_utf8(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  ucls_meta: &[i32], ucls_ranges: &[u32], inst_len: i32,
  text: &[u8], text_len: usize, sp: usize, next_sp: usize, has_cp: bool, cp: u32, multiline: i32, num_slots: usize,
  cur_pc: &[i32], cur_caps: &[i32], cur_n: usize,
  nxt_pc: &mut [i32], nxt_caps: &mut [i32], nlen_arr: &mut [usize],
  vis: &mut [u32], gen_c: u32,
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32 {
  let mut found_now: i32 = 0i32
  let mut ti: usize = 0usize
  while ti < cur_n && ti < cur_pc.len() {
    let pc: i32 = cur_pc[ti]
    let pcu: usize = pc as usize
    if pcu >= op.len() || pcu >= arg1.len() { break }
    let opc: u8 = op[pcu]
    let coff: usize = ti * 32usize
    if opc == 8u8 {
      let mut s: usize = 0usize
      while s < num_slots && s < out_caps.len() && coff + s < cur_caps.len() {
        out_caps[s] = cur_caps[coff + s]
        s = s + 1usize
      }
      found_now = 1i32
      break
    }
    if has_cp {
      let mut matched: bool = false
      if opc == 0u8 {
        matched = (cp as i32) == arg1[pcu]
      } else if opc == 1u8 {
        matched = cp != 10u32
      } else if opc == 2u8 {
        matched = class_has_cp(class_bits, ucls_meta, ucls_ranges, arg1[pcu] as usize, cp)
      }
      if matched {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, next_sp, multiline, pc + 1i32, num_slots, cur_caps, coff, nxt_pc, nxt_caps, nlen_arr, vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      }
    }
    ti = ti + 1usize
  }
  return found_now
}

fn pike_find_captures_utf8(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  ucls_meta: &[i32], ucls_ranges: &[u32],
  pf: &[i32],
  text: &[u8], text_len: usize, search_from: usize, limit_end: usize, multiline: i32, anchored_only: i32,
  c_pc: &mut [i32], c_caps: &mut [i32],
  n_pc: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
{
  let inst_len: i32 = pf[0]
  let num_groups: usize = pf[1] as usize
  let num_slots: usize = (num_groups + 1usize) * 2usize
  let end_lim: usize = if limit_end <= text_len { limit_end } else { text_len }

  let mut init_caps: [i32; 32] = [-1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32, -1i32]
  let mut clen_arr: [usize; 1] = [0usize]
  let mut nlen_arr: [usize; 1] = [0usize]
  let mut cp_len_box: [usize; 1] = [0usize]
  let mut found: i32 = 0i32
  let mut cur_is_a: i32 = 1i32
  let mut gen_c: u32 = gen_box[0]

  let mut sp: usize = search_from
  while sp <= end_lim {
    if found == 0i32 && (anchored_only == 0i32 || sp == search_from) {
      if clen_arr[0] == 0usize {
        gen_c = gen_c + 1u32
        if gen_c == 0u32 {
          let mut zi: usize = 0usize
          while zi < (inst_len as usize) && zi < vis.len() {
            if zi < vis.len() { vis[zi] = 0u32 }
            zi = zi + 1usize
          }
          gen_c = 1u32
        }
      }
      if cur_is_a != 0i32 {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, num_slots, &init_caps[0..32], 0usize, c_pc, c_caps, &mut clen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      } else {
        add_thread_caps(op, arg1, arg2, inst_len, text, text_len, sp, multiline, 0i32, num_slots, &init_caps[0..32], 0usize, n_pc, n_caps, &mut clen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old)
      }
    }

    let has_cp: bool = sp < end_lim
    let cp: u32 = if has_cp { utf8_decode_at(text, end_lim, sp, &mut cp_len_box[0..1]) } else { 0u32 }
    let step_len: usize = if has_cp {
      if cp_len_box[0] > 0usize { cp_len_box[0] } else { 1usize }
    } else { 1usize }
    let next_sp: usize = sp + step_len

    let cur_n: usize = clen_arr[0]
    if cur_n == 0usize {
      if found != 0i32 || anchored_only != 0i32 { break }
      if !has_cp { break }
      sp = next_sp
      continue
    }

    gen_c = gen_c + 1u32
    if gen_c == 0u32 {
      let mut zi: usize = 0usize
      while zi < (inst_len as usize) && zi < vis.len() {
        if zi < vis.len() { vis[zi] = 0u32 }
        zi = zi + 1usize
      }
      gen_c = 1u32
    }
    nlen_arr[0] = 0usize

    let hit_now: i32 = if cur_is_a != 0i32 {
      step_caps_list_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, inst_len, text, text_len, sp, next_sp, has_cp, cp, multiline, num_slots, c_pc, c_caps, cur_n, n_pc, n_caps, &mut nlen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps)
    } else {
      step_caps_list_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, inst_len, text, text_len, sp, next_sp, has_cp, cp, multiline, num_slots, n_pc, n_caps, cur_n, c_pc, c_caps, &mut nlen_arr[0..1], vis, gen_c, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps)
    }
    if hit_now != 0i32 {
      found = 1i32
    }

    clen_arr[0] = nlen_arr[0]
    cur_is_a = 1i32 - cur_is_a
    if clen_arr[0] == 0usize && found != 0i32 {
      break
    }
    if !has_cp { break }
    sp = next_sp
  }

  gen_box[0] = gen_c
  return found
}

fn regex_find_first_utf8(
  op: &[u8], arg1: &[i32], arg2: &[i32], class_bits: &[u64],
  ucls_meta: &[i32], ucls_ranges: &[u32],
  pf: &[i32],
  text: &[u8], text_len: usize, search_from: usize, multiline: i32, need_caps: i32,
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  c_caps: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out_caps: &mut [i32]
) -> i32
  requires(pf.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
  requires(out_caps.len() >= 2usize)
{
  out_caps[0] = -1i32
  out_caps[1] = -1i32
  let hit: i32 = nfa_find_span_utf8(
    op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
    text, text_len, search_from, multiline, 0i32,
    c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, out_caps
  )
  if hit == 0i32 { return 0i32 }
  if need_caps == 0i32 || pf[1] == 0i32 {
    return 1i32
  }
  let ms: usize = out_caps[0] as usize
  let me: usize = out_caps[1] as usize
  return pike_find_captures_utf8(
    op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
    text, text_len, ms, me, multiline, 1i32,
    c_pc, c_caps, n_pc, n_caps, vis, gen_box,
    work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_caps
  )
}

// Helper to advance past a single codepoint (1..4 bytes) on zero-width matches
#inline
fn next_cp_byte_step(text: &[u8], text_len: usize, pos: usize, utf8_mode: bool) -> usize {
  if !utf8_mode || pos >= text_len { return 1usize }
  let mut lb: [usize; 1] = [0usize]
  let _cp: u32 = utf8_decode_at(text, text_len, pos, &mut lb[0..1])
  return if lb[0] > 0usize { lb[0] } else { 1usize }
}

// ---------- Replacement Template Expansion ----------
// Supports $0, $1..$9, $$, \1..\9, \\, \n, \r, \t

fn expand_replacement(
  repl: &[u8], repl_len: usize,
  text: &[u8], num_groups: usize, caps: &[i32],
  out: &mut [u8], pos: usize
) -> usize {
  let mut p: usize = pos
  let mut i: usize = 0usize
  let rlen: usize = if repl_len <= repl.len() { repl_len } else { repl.len() }
  while i < rlen {
    if i >= repl.len() { break }
    let ch: u8 = repl[i]
    let i1: usize = i + 1usize
    if ch == 36u8 && i1 < rlen && i1 < repl.len() {
      let nxt: u8 = repl[i1]
      if nxt == 36u8 {
        p = b_push(out, p, 36u8)
        i = i + 2usize
        continue
      }
      if nxt >= 48u8 && nxt <= 57u8 {
        let g: usize = (nxt - 48u8) as usize
        let s0: usize = g * 2usize
        let s1: usize = s0 + 1usize
        if g <= num_groups && s1 < caps.len() && s0 < caps.len() {
          let gs: i32 = caps[s0]
          let ge: i32 = caps[s1]
          if gs >= 0i32 && ge >= gs {
            p = b_push_slice(out, p, text, gs as usize, ge as usize)
          }
        }
        i = i + 2usize
        continue
      }
    } else if ch == 92u8 && i1 < rlen && i1 < repl.len() {
      let nxt: u8 = repl[i1]
      if nxt == 92u8 {
        p = b_push(out, p, 92u8)
        i = i + 2usize
        continue
      } else if nxt == 110u8 {
        p = b_push(out, p, 10u8)
        i = i + 2usize
        continue
      } else if nxt == 114u8 {
        p = b_push(out, p, 13u8)
        i = i + 2usize
        continue
      } else if nxt == 116u8 {
        p = b_push(out, p, 9u8)
        i = i + 2usize
        continue
      } else if nxt >= 49u8 && nxt <= 57u8 {
        let g: usize = (nxt - 48u8) as usize
        let s0: usize = g * 2usize
        let s1: usize = s0 + 1usize
        if g <= num_groups && s1 < caps.len() && s0 < caps.len() {
          let gs: i32 = caps[s0]
          let ge: i32 = caps[s1]
          if gs >= 0i32 && ge >= gs {
            p = b_push_slice(out, p, text, gs as usize, ge as usize)
          }
        }
        i = i + 2usize
        continue
      }
    }
    p = b_push(out, p, ch)
    i = i + 1usize
  }
  return p
}

fn expand_replacement_hash(
  repl: &[u8], repl_len: usize,
  text: &[u8], num_groups: usize, caps: &[i32],
  h_in: u64, len_box: &mut [u64]
) -> u64
  requires(len_box.len() >= 1usize)
{
  let mut h: u64 = h_in
  let mut added: u64 = 0u64
  let mut i: usize = 0usize
  let rlen: usize = if repl_len <= repl.len() { repl_len } else { repl.len() }
  while i < rlen {
    if i >= repl.len() { break }
    let ch: u8 = repl[i]
    let i1: usize = i + 1usize
    if ch == 36u8 && i1 < rlen && i1 < repl.len() {
      let nxt: u8 = repl[i1]
      if nxt == 36u8 {
        h = fnv1a_byte(h, 36u8); added = added + 1u64; i = i + 2usize; continue
      }
      if nxt >= 48u8 && nxt <= 57u8 {
        let g: usize = (nxt - 48u8) as usize
        let s0: usize = g * 2usize
        let s1: usize = s0 + 1usize
        if g <= num_groups && s1 < caps.len() && s0 < caps.len() {
          let gs: i32 = caps[s0]
          let ge: i32 = caps[s1]
          if gs >= 0i32 && ge >= gs {
            h = fnv1a_slice(h, text, gs as usize, ge as usize)
            added = added + ((ge - gs) as u64)
          }
        }
        i = i + 2usize
        continue
      }
    } else if ch == 92u8 && i1 < rlen && i1 < repl.len() {
      let nxt: u8 = repl[i1]
      if nxt == 92u8 { h = fnv1a_byte(h, 92u8); added = added + 1u64; i = i + 2usize; continue }
      else if nxt == 110u8 { h = fnv1a_byte(h, 10u8); added = added + 1u64; i = i + 2usize; continue }
      else if nxt == 114u8 { h = fnv1a_byte(h, 13u8); added = added + 1u64; i = i + 2usize; continue }
      else if nxt == 116u8 { h = fnv1a_byte(h, 9u8); added = added + 1u64; i = i + 2usize; continue }
      else if nxt >= 49u8 && nxt <= 57u8 {
        let g: usize = (nxt - 48u8) as usize
        let s0: usize = g * 2usize
        let s1: usize = s0 + 1usize
        if g <= num_groups && s1 < caps.len() && s0 < caps.len() {
          let gs: i32 = caps[s0]
          let ge: i32 = caps[s1]
          if gs >= 0i32 && ge >= gs {
            h = fnv1a_slice(h, text, gs as usize, ge as usize)
            added = added + ((ge - gs) as u64)
          }
        }
        i = i + 2usize
        continue
      }
    }
    h = fnv1a_byte(h, ch)
    added = added + 1u64
    i = i + 1usize
  }
  len_box[0] = len_box[0] + added
  return h
}

// ---------- CLI String Matching & Integer Parsing ----------

fn eq_str(buf: &[u8], n: usize, lit: &[u8]) -> bool {
  if n != lit.len() { return false }
  let mut i: usize = 0usize
  while i < n {
    if i < buf.len() && i < lit.len() {
      if buf[i] != lit[i] { return false }
    } else {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn eq_str_s(buf: &[u8], n: usize, lit: str) -> bool {
  let l: usize = lit.len()
  if n != l || n > buf.len() { return false }
  let mut i: usize = 0usize
  while i < n {
    if i < buf.len() {
      if buf[i] != str_byte(lit, i) { return false }
    } else {
      return false
    }
    i = i + 1usize
  }
  return true
}

fn parse_u64_strict(buf: &[u8], n: usize, ok_box: &mut [i32]) -> u64
  requires(ok_box.len() >= 1usize)
{
  if n == 0usize || n > buf.len() { ok_box[0] = 0i32; return 0u64 }
  let mut v: u64 = 0u64
  let mut i: usize = 0usize
  while i < n {
    if i >= buf.len() { ok_box[0] = 0i32; return 0u64 }
    let c: u8 = buf[i]
    if c < 48u8 || c > 57u8 { ok_box[0] = 0i32; return 0u64 }
    v = v * 10u64 + ((c - 48u8) as u64)
    i = i + 1usize
  }
  ok_box[0] = 1i32
  return v
}

fn write_err(msg: &[u8]) -> () {
  let _w: i64 = write_stderr_bytes(msg)
}

fn write_err_s(s: str) -> () {
  let n: usize = s.len()
  if n == 0usize { return }
  region r {
    let mut b = alloc<u8>(n) in r
    for i in 0usize..n { b[i] = str_byte(s, i) }
    let _w: i64 = write_stderr_bytes(&b[0..n])
  }
}

fn str_to_bytes_copy(dst: &mut [u8], src: &[u8]) -> usize {
  let slen: usize = src.len()
  let dlen: usize = dst.len()
  let n: usize = if slen <= dlen { slen } else { dlen }
  let mut i: usize = 0usize
  while i < n {
    if i < dst.len() && i < src.len() {
      dst[i] = src[i]
    }
    i = i + 1usize
  }
  return n
}

// ---------- Canonical Parity Self-Test Suite (44 Tricky Vectors + Invalid Syntax Checks) ----------

fn run_one_vec(
  vid: i32, mode: i32, multiline: i32,
  pat: &[u8], pat_len: usize, txt: &[u8], txt_len: usize, repl: &[u8], repl_len: usize,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32], class_bits: &mut [u64],
  ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  pf: &mut [i32], start_bits: &mut [u64], prefix_bytes: &mut [u8],
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  c_caps: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out: &mut [u8], pos_box: &mut [usize], digest_box: &mut [u64],
  tmp_out: &mut [u8], line: &mut [u8]
) -> ()
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(prefix_bytes.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
  requires(pos_box.len() >= 1usize)
  requires(digest_box.len() >= 1usize)
  requires(line.len() >= 1usize)
  requires(pat_len <= pat_len)
  requires(txt_len <= txt_len)
  requires(repl_len <= repl_len)
{
  // mode: 0 = find+caps, 1 = findall+caps, 2 = replace, 3 = invalid-syntax-check
  let mut lp: usize = 0usize
  line[0] = 86u8; lp = 1usize // 'V'
  lp = b_push_i64(line, lp, vid as i64)
  lp = b_push(line, lp, 58u8) // ':'
  lp = b_push(line, lp, 32u8)

  let rc: i32 = compile_regex(pat, pat_len, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
  if mode == 3i32 {
    if rc < 0i32 {
      // "ERR_OK"
      let msg: [u8; 6] = [69u8, 82u8, 82u8, 95u8, 79u8, 75u8]
      lp = b_push_cstr(line, lp, &msg[0..6])
    } else {
      let msg: [u8; 8] = [69u8, 82u8, 82u8, 95u8, 77u8, 73u8, 83u8, 83u8]
      lp = b_push_cstr(line, lp, &msg[0..8])
    }
    lp = b_push(line, lp, 10u8)
    digest_box[0] = fnv1a_slice(digest_box[0], line, 0usize, lp)
    let mut p: usize = flush_if_near_full(out, pos_box[0], lp + 16usize)
    p = b_push_slice(out, p, line, 0usize, lp)
    pos_box[0] = p
    return
  }

  if rc < 0i32 {
    let msg: [u8; 11] = [67u8, 79u8, 77u8, 80u8, 73u8, 76u8, 69u8, 95u8, 69u8, 82u8, 82u8]
    lp = b_push_cstr(line, lp, &msg[0..11])
    lp = b_push(line, lp, 10u8)
    digest_box[0] = fnv1a_slice(digest_box[0], line, 0usize, lp)
    let mut p: usize = flush_if_near_full(out, pos_box[0], lp + 16usize)
    p = b_push_slice(out, p, line, 0usize, lp)
    pos_box[0] = p
    return
  }

  region r_vc {
  let mut caps = alloc<i32>(32usize) in r_vc
  for ci in 0usize..32usize { caps[ci] = -1i32 }
  let ng: usize = pf[1] as usize

  if mode == 0i32 {
    let hit: i32 = regex_find_first(
      op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
      txt, txt_len, 0usize, multiline, 1i32,
      c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
      stk_pc, stk_kind, stk_slot, stk_old, caps
    )
    if hit == 0i32 {
      let msg: [u8; 4] = [78u8, 79u8, 78u8, 69u8]
      lp = b_push_cstr(line, lp, &msg[0..4])
    } else {
      let mut g: usize = 0usize
      while g <= ng {
        if g > 0usize { lp = b_push(line, lp, 32u8) }
        lp = b_push(line, lp, 40u8)
        lp = b_push_i64(line, lp, caps[g * 2usize] as i64)
        lp = b_push(line, lp, 44u8)
        lp = b_push_i64(line, lp, caps[g * 2usize + 1usize] as i64)
        lp = b_push(line, lp, 41u8)
        g = g + 1usize
      }
    }
  } else if mode == 1i32 {
    let mut cur: usize = 0usize
    let mut cnt: usize = 0usize
    while cur <= txt_len {
      let hit: i32 = regex_find_first(
        op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
        txt, txt_len, cur, multiline, 1i32,
        c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
        stk_pc, stk_kind, stk_slot, stk_old, caps
      )
      if hit == 0i32 { break }
      if cnt > 0usize { lp = b_push(line, lp, 59u8) }
      let mut g: usize = 0usize
      while g <= ng {
        if g > 0usize { lp = b_push(line, lp, 32u8) }
        lp = b_push(line, lp, 40u8)
        lp = b_push_i64(line, lp, caps[g * 2usize] as i64)
        lp = b_push(line, lp, 44u8)
        lp = b_push_i64(line, lp, caps[g * 2usize + 1usize] as i64)
        lp = b_push(line, lp, 41u8)
        g = g + 1usize
      }
      cnt = cnt + 1usize
      let ms: usize = caps[0] as usize
      let me: usize = caps[1] as usize
      if me > ms {
        cur = me
      } else {
        cur = me + 1usize
      }
    }
    if cnt == 0usize {
      let msg: [u8; 4] = [78u8, 79u8, 78u8, 69u8]
      lp = b_push_cstr(line, lp, &msg[0..4])
    }
  } else if mode == 2i32 {
    let mut cur: usize = 0usize
    let mut last_copy: usize = 0usize
    let mut tp: usize = 0usize
    while cur <= txt_len {
      let hit: i32 = regex_find_first(
        op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
        txt, txt_len, cur, multiline, 1i32,
        c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
        stk_pc, stk_kind, stk_slot, stk_old, caps
      )
      if hit == 0i32 { break }
      let ms: usize = caps[0] as usize
      let me: usize = caps[1] as usize
      tp = b_push_slice(tmp_out, tp, txt, last_copy, ms)
      tp = expand_replacement(repl, repl_len, txt, ng, caps, tmp_out, tp)
      last_copy = me
      if me > ms {
        cur = me
      } else {
        if me < txt_len {
          tp = b_push(tmp_out, tp, txt[me])
          last_copy = me + 1usize
        }
        cur = me + 1usize
      }
    }
    tp = b_push_slice(tmp_out, tp, txt, last_copy, txt_len)
    lp = b_push_slice(line, lp, tmp_out, 0usize, tp)
  }
  }

  lp = b_push(line, lp, 10u8)
  digest_box[0] = fnv1a_slice(digest_box[0], line, 0usize, lp)
  let mut p: usize = flush_if_near_full(out, pos_box[0], lp + 16usize)
  p = b_push_slice(out, p, line, 0usize, lp)
  pos_box[0] = p
}

// Helper to run selftest with 45 tricky vectors (identical to regex_ref.py and regex_ref.cpp)
fn run_selftest(
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32], class_bits: &mut [u64],
  ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  pf: &mut [i32], start_bits: &mut [u64], prefix_bytes: &mut [u8],
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  c_caps: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32],
  work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  out: &mut [u8], tmp_out: &mut [u8], line_buf: &mut [u8]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(prefix_bytes.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
  requires(line_buf.len() >= 1usize)
{
  region r_st {
  let mut pos_box = alloc<usize>(1usize) in r_st
  pos_box[0] = 0usize
  let mut digest_box = alloc<u64>(1usize) in r_st
  digest_box[0] = 14695981039346656037u64
  let empty: [u8; 1] = [0u8]

  // V1: literal match
  let p1: [u8; 5] = [104u8, 101u8, 108u8, 108u8, 111u8] // "hello"
  let t1: [u8; 15] = [115u8, 97u8, 121u8, 32u8, 104u8, 101u8, 108u8, 108u8, 111u8, 32u8, 119u8, 111u8, 114u8, 108u8, 100u8] // "say hello world"
  run_one_vec(1i32, 0i32, 0i32, &p1, 5usize, &t1, 15usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V2: literal miss
  let p2: [u8; 3] = [120u8, 121u8, 122u8] // "xyz"
  run_one_vec(2i32, 0i32, 0i32, &p2, 3usize, &t1, 15usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V3: wildcard '.' does not match '\n'
  let p3: [u8; 3] = [97u8, 46u8, 98u8] // "a.b"
  let t3: [u8; 7] = [97u8, 10u8, 98u8, 32u8, 97u8, 95u8, 98u8] // "a\nb a_b"
  run_one_vec(3i32, 0i32, 0i32, &p3, 3usize, &t3, 7usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V4: greedy star + findall with empty matches: "a*" on "aba"
  let p4: [u8; 2] = [97u8, 42u8] // "a*"
  let t4: [u8; 3] = [97u8, 98u8, 97u8] // "aba"
  run_one_vec(4i32, 1i32, 0i32, &p4, 2usize, &t4, 3usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V5: greedy plus: "a+" on "baaabaa"
  let p5: [u8; 2] = [97u8, 43u8] // "a+"
  let t5: [u8; 7] = [98u8, 97u8, 97u8, 97u8, 98u8, 97u8, 97u8] // "baaabaa"
  run_one_vec(5i32, 1i32, 0i32, &p5, 2usize, &t5, 7usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V6: optional '?': "colou?r" on "color colour colouur"
  let p6: [u8; 7] = [99u8, 111u8, 108u8, 111u8, 117u8, 63u8, 114u8] // "colou?r"
  let t6: [u8; 20] = [99u8, 111u8, 108u8, 111u8, 114u8, 32u8, 99u8, 111u8, 108u8, 111u8, 117u8, 114u8, 32u8, 99u8, 111u8, 108u8, 111u8, 117u8, 117u8, 114u8]
  run_one_vec(6i32, 1i32, 0i32, &p6, 7usize, &t6, 20usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V7: leftmost-first alternation: "(a|ab)" on "ab" -> (0,1) (0,1)
  let p7: [u8; 6] = [40u8, 97u8, 124u8, 97u8, 98u8, 41u8] // "(a|ab)"
  let t7: [u8; 2] = [97u8, 98u8] // "ab"
  run_one_vec(7i32, 0i32, 0i32, &p7, 6usize, &t7, 2usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V8: alternation with continuation: "(a|ab)c" on "abc" -> (0,3) (0,2)
  let p8: [u8; 7] = [40u8, 97u8, 124u8, 97u8, 98u8, 41u8, 99u8] // "(a|ab)c"
  let t8: [u8; 3] = [97u8, 98u8, 99u8] // "abc"
  run_one_vec(8i32, 0i32, 0i32, &p8, 7usize, &t8, 3usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V9: greedy split between adjacent groups: "(a+)(a+)" on "aaa" -> (0,3) (0,2) (2,3)
  let p9: [u8; 8] = [40u8, 97u8, 43u8, 41u8, 40u8, 97u8, 43u8, 41u8] // "(a+)(a+)"
  let t9: [u8; 3] = [97u8, 97u8, 97u8] // "aaa"
  run_one_vec(9i32, 0i32, 0i32, &p9, 8usize, &t9, 3usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V10: lazy quantifier "+?" : "a+?" on "aaa" findall -> (0,1);(1,2);(2,3)
  let p10: [u8; 3] = [97u8, 43u8, 63u8] // "a+?"
  run_one_vec(10i32, 1i32, 0i32, &p10, 3usize, &t9, 3usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V11: lazy tag match "<.*?>" on "<b>hi</b><i>ok</i>"
  let p11: [u8; 5] = [60u8, 46u8, 42u8, 63u8, 62u8] // "<.*?>"
  let t11: [u8; 18] = [60u8, 98u8, 62u8, 104u8, 105u8, 60u8, 47u8, 98u8, 62u8, 60u8, 105u8, 62u8, 111u8, 107u8, 60u8, 47u8, 105u8, 62u8]
  run_one_vec(11i32, 1i32, 0i32, &p11, 5usize, &t11, 18usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V12: optional unmatched group "(a|b)?" on "c" -> (0,0) (-1,-1)
  let p12: [u8; 6] = [40u8, 97u8, 124u8, 98u8, 41u8, 63u8] // "(a|b)?"
  let t12: [u8; 1] = [99u8] // "c"
  run_one_vec(12i32, 0i32, 0i32, &p12, 6usize, &t12, 1usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V13: nested capture groups "((a+)(b+))" on "xaaabbby"
  let p13: [u8; 10] = [40u8, 40u8, 97u8, 43u8, 41u8, 40u8, 98u8, 43u8, 41u8, 41u8] // "((a+)(b+))"
  let t13: [u8; 8] = [120u8, 97u8, 97u8, 97u8, 98u8, 98u8, 98u8, 121u8] // "xaaabbby"
  run_one_vec(13i32, 0i32, 0i32, &p13, 10usize, &t13, 8usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V14: non-capturing group "(?:foo|bar)-(\d+)" on "bar-42 foo-7"
  let p14: [u8; 17] = [40u8, 63u8, 58u8, 102u8, 111u8, 111u8, 124u8, 98u8, 97u8, 114u8, 41u8, 45u8, 40u8, 92u8, 100u8, 43u8, 41u8]
  let t14: [u8; 12] = [98u8, 97u8, 114u8, 45u8, 52u8, 50u8, 32u8, 102u8, 111u8, 111u8, 45u8, 55u8]
  run_one_vec(14i32, 1i32, 0i32, &p14, 17usize, &t14, 12usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V15: character class range "[a-z]+" on "123abc456def"
  let p15: [u8; 6] = [91u8, 97u8, 45u8, 122u8, 93u8, 43u8] // "[a-z]+"
  let t15: [u8; 12] = [49u8, 50u8, 51u8, 97u8, 98u8, 99u8, 52u8, 53u8, 54u8, 100u8, 101u8, 102u8]
  run_one_vec(15i32, 1i32, 0i32, &p15, 6usize, &t15, 12usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V16: negated character class "[^0-9]+" on "12ab\ncd34"
  let p16: [u8; 7] = [91u8, 94u8, 48u8, 45u8, 57u8, 93u8, 43u8] // "[^0-9]+"
  let t16: [u8; 9] = [49u8, 50u8, 97u8, 98u8, 10u8, 99u8, 100u8, 51u8, 52u8]
  run_one_vec(16i32, 1i32, 0i32, &p16, 7usize, &t16, 9usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V17: class with leading ']' and trailing '-': "[]a-]+" on "x]-a[y"
  let p17: [u8; 6] = [91u8, 93u8, 97u8, 45u8, 93u8, 43u8] // "[]a-]+"
  let t17: [u8; 6] = [120u8, 93u8, 45u8, 97u8, 91u8, 121u8] // "x]-a[y"
  run_one_vec(17i32, 0i32, 0i32, &p17, 6usize, &t17, 6usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V18: class with escapes "[\d_]+" on "ab_12-34_z"
  let p18: [u8; 6] = [91u8, 92u8, 100u8, 95u8, 93u8, 43u8] // "[\d_]+"
  let t18: [u8; 10] = [97u8, 98u8, 95u8, 49u8, 50u8, 45u8, 51u8, 52u8, 95u8, 122u8]
  run_one_vec(18i32, 1i32, 0i32, &p18, 6usize, &t18, 10usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V19: anchors ^ and $ non-multiline match: "^abc$" on "abc"
  let p19: [u8; 5] = [94u8, 97u8, 98u8, 99u8, 36u8] // "^abc$"
  run_one_vec(19i32, 0i32, 0i32, &p19, 5usize, &t8, 3usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V20: anchors ^ and $ non-multiline miss: "^abc$" on "xabc"
  let t20: [u8; 4] = [120u8, 97u8, 98u8, 99u8] // "xabc"
  run_one_vec(20i32, 0i32, 0i32, &p19, 5usize, &t20, 4usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V21: anchors ^ and $ multiline findall: "^[a-z]+$" on "foo\n123\nbar\nbaz"
  let p21: [u8; 8] = [94u8, 91u8, 97u8, 45u8, 122u8, 93u8, 43u8, 36u8] // "^[a-z]+$"
  let t21: [u8; 15] = [102u8, 111u8, 111u8, 10u8, 49u8, 50u8, 51u8, 10u8, 98u8, 97u8, 114u8, 10u8, 98u8, 97u8, 122u8]
  run_one_vec(21i32, 1i32, 1i32, &p21, 8usize, &t21, 15usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V22: shorthands \w+ \s+ \d+ on "key_1 \t 9082"
  let p22: [u8; 15] = [40u8, 92u8, 119u8, 43u8, 41u8, 92u8, 115u8, 43u8, 40u8, 92u8, 100u8, 43u8, 41u8, 0u8, 0u8] // "(\w+)\s+(\d+)" len=13
  let t22: [u8; 12] = [107u8, 101u8, 121u8, 95u8, 49u8, 32u8, 9u8, 32u8, 57u8, 48u8, 56u8, 50u8]
  run_one_vec(22i32, 0i32, 0i32, &p22, 13usize, &t22, 12usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V23: negated shorthands \D+ \W+ \S+ on "12ab!!cd 9"
  let p23: [u8; 9] = [92u8, 68u8, 43u8, 92u8, 87u8, 43u8, 92u8, 83u8, 43u8] // "\D+\W+\S+"
  let t23: [u8; 10] = [49u8, 50u8, 97u8, 98u8, 33u8, 33u8, 99u8, 100u8, 32u8, 57u8]
  run_one_vec(23i32, 0i32, 0i32, &p23, 9usize, &t23, 10usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V24: escaped metacharacters "\.\*\+\?\(\)\[\]\\" on "a.*+?()[]\b"
  let p24: [u8; 18] = [92u8, 46u8, 92u8, 42u8, 92u8, 43u8, 92u8, 63u8, 92u8, 40u8, 92u8, 41u8, 92u8, 91u8, 92u8, 93u8, 92u8, 92u8]
  let t24: [u8; 11] = [97u8, 46u8, 42u8, 43u8, 63u8, 40u8, 41u8, 91u8, 93u8, 92u8, 98u8]
  run_one_vec(24i32, 0i32, 0i32, &p24, 18usize, &t24, 11usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V25: escaped \n and \t: "a\tb\nc" on "xa\tb\ncy"
  let p25: [u8; 7] = [97u8, 92u8, 116u8, 98u8, 92u8, 110u8, 99u8] // "a\tb\nc"
  let t25: [u8; 7] = [120u8, 97u8, 9u8, 98u8, 10u8, 99u8, 121u8]
  run_one_vec(25i32, 0i32, 0i32, &p25, 7usize, &t25, 7usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V26: IPv4 extractor "(\d+)\.(\d+)\.(\d+)\.(\d+)" on "src=10.24.0.199 dst=192.168.1.5"
  let p26: [u8; 26] = [40u8, 92u8, 100u8, 43u8, 41u8, 92u8, 46u8, 40u8, 92u8, 100u8, 43u8, 41u8, 92u8, 46u8, 40u8, 92u8, 100u8, 43u8, 41u8, 92u8, 46u8, 40u8, 92u8, 100u8, 43u8, 41u8]
  let t26: [u8; 31] = [115u8, 114u8, 99u8, 61u8, 49u8, 48u8, 46u8, 50u8, 52u8, 46u8, 48u8, 46u8, 49u8, 57u8, 57u8, 32u8, 100u8, 115u8, 116u8, 61u8, 49u8, 57u8, 50u8, 46u8, 49u8, 54u8, 56u8, 46u8, 49u8, 46u8, 53u8]
  run_one_vec(26i32, 1i32, 0i32, &p26, 26usize, &t26, 31usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V27: email-like pattern "([a-zA-Z0-9._-]+)@([a-zA-Z0-9.-]+)\.([a-z]+)" on "hi eva.k_1@phase-lang.dev!"
  let p27: [u8; 44] = [
    40u8, 91u8, 97u8, 45u8, 122u8, 65u8, 45u8, 90u8, 48u8, 45u8, 57u8, 46u8, 95u8, 45u8, 93u8, 43u8, 41u8, 64u8,
    40u8, 91u8, 97u8, 45u8, 122u8, 65u8, 45u8, 90u8, 48u8, 45u8, 57u8, 46u8, 45u8, 93u8, 43u8, 41u8, 92u8, 46u8,
    40u8, 91u8, 97u8, 45u8, 122u8, 93u8, 43u8, 41u8
  ]
  let t27: [u8; 26] = [
    104u8, 105u8, 32u8, 101u8, 118u8, 97u8, 46u8, 107u8, 95u8, 49u8, 64u8,
    112u8, 104u8, 97u8, 115u8, 101u8, 45u8, 108u8, 97u8, 110u8, 103u8, 46u8, 100u8, 101u8, 118u8, 33u8
  ]
  run_one_vec(27i32, 0i32, 0i32, &p27, 44usize, &t27, 26usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V28: multi-way alternation "(GET|POST|PUT|DELETE) (/[\w/.-]+)" on "POST /api/v2/users.json ok"
  let p28: [u8; 33] = [
    40u8, 71u8, 69u8, 84u8, 124u8, 80u8, 79u8, 83u8, 84u8, 124u8, 80u8, 85u8, 84u8, 124u8, 68u8, 69u8, 76u8, 69u8, 84u8, 69u8, 41u8,
    32u8, 40u8, 47u8, 91u8, 92u8, 119u8, 47u8, 46u8, 45u8, 93u8, 43u8, 41u8
  ]
  let t28: [u8; 26] = [
    80u8, 79u8, 83u8, 84u8, 32u8, 47u8, 97u8, 112u8, 105u8, 47u8, 118u8, 50u8, 47u8,
    117u8, 115u8, 101u8, 114u8, 115u8, 46u8, 106u8, 115u8, 111u8, 110u8, 32u8, 111u8, 107u8
  ]
  run_one_vec(28i32, 0i32, 0i32, &p28, 33usize, &t28, 26usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V29: empty alternation branch "a|" on "ba" -> (0,0) (matches empty at start before 'b'!)
  let p29: [u8; 2] = [97u8, 124u8] // "a|"
  let t29: [u8; 2] = [98u8, 97u8] // "ba"
  run_one_vec(29i32, 0i32, 0i32, &p29, 2usize, &t29, 2usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V30: leading empty alternation branch "|a" on "a" -> (0,0) (empty branch wins leftmost-first!)
  let p30: [u8; 2] = [124u8, 97u8] // "|a"
  let t30: [u8; 1] = [97u8] // "a"
  run_one_vec(30i32, 0i32, 0i32, &p30, 2usize, &t30, 1usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V31: empty pattern "" on "ab" findall -> (0,0);(1,1);(2,2)
  run_one_vec(31i32, 1i32, 0i32, &empty, 0usize, &t7, 2usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V32: empty haystack "" with "a*" -> (0,0)
  run_one_vec(32i32, 0i32, 0i32, &p4, 2usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V33: empty haystack "" with "^$" -> (0,0)
  let p33: [u8; 2] = [94u8, 36u8] // "^$"
  run_one_vec(33i32, 0i32, 0i32, &p33, 2usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V34: repeated nullable loop "(?:a*)*b" on "aaab" -> (0,4)
  let p34: [u8; 9] = [40u8, 63u8, 58u8, 97u8, 42u8, 41u8, 42u8, 98u8, 0u8] // "(?:a*)*b" len=8
  let t34: [u8; 4] = [97u8, 97u8, 97u8, 98u8] // "aaab"
  run_one_vec(34i32, 0i32, 0i32, &p34, 8usize, &t34, 4usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V35: replace with capture swap "(\w+)=(\d+)" -> "$2:$1" on "a=10 b=200"
  let p35: [u8; 11] = [40u8, 92u8, 119u8, 43u8, 41u8, 61u8, 40u8, 92u8, 100u8, 43u8, 41u8] // "(\w+)=(\d+)"
  let t35: [u8; 10] = [97u8, 61u8, 49u8, 48u8, 32u8, 98u8, 61u8, 50u8, 48u8, 48u8] // "a=10 b=200"
  let r35: [u8; 5] = [36u8, 50u8, 58u8, 36u8, 49u8] // "$2:$1"
  run_one_vec(35i32, 2i32, 0i32, &p35, 11usize, &t35, 10usize, &r35, 5usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V36: replace with $0 and literal $$: "\d+" -> "[$$0=$0]" on "id 42 ok 7"
  let p36: [u8; 3] = [92u8, 100u8, 43u8] // "\d+"
  let t36: [u8; 10] = [105u8, 100u8, 32u8, 52u8, 50u8, 32u8, 111u8, 107u8, 32u8, 55u8]
  let r36: [u8; 8] = [91u8, 36u8, 36u8, 48u8, 61u8, 36u8, 48u8, 93u8] // "[$$0=$0]"
  run_one_vec(36i32, 2i32, 0i32, &p36, 3usize, &t36, 10usize, &r36, 8usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V37: replace date format "(\d\d\d\d)-(\d\d)-(\d\d)" -> "$3/$2/$1" on "d=2026-12-24."
  let p37: [u8; 24] = [
    40u8, 92u8, 100u8, 92u8, 100u8, 92u8, 100u8, 92u8, 100u8, 41u8, 45u8,
    40u8, 92u8, 100u8, 92u8, 100u8, 41u8, 45u8,
    40u8, 92u8, 100u8, 92u8, 100u8, 41u8
  ]
  let t37: [u8; 13] = [100u8, 61u8, 50u8, 48u8, 50u8, 54u8, 45u8, 49u8, 50u8, 45u8, 50u8, 52u8, 46u8]
  let r37: [u8; 8] = [36u8, 51u8, 47u8, 36u8, 50u8, 47u8, 36u8, 49u8] // "$3/$2/$1"
  run_one_vec(37i32, 2i32, 0i32, &p37, 24usize, &t37, 13usize, &r37, 8usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V38: replace empty matches "a*" -> "X" on "bab" -> "XbXXbX" (exact Python re.sub parity!)
  let t38: [u8; 3] = [98u8, 97u8, 98u8] // "bab"
  let r38: [u8; 1] = [88u8] // "X"
  run_one_vec(38i32, 2i32, 0i32, &p4, 2usize, &t38, 3usize, &r38, 1usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V39: prefix prefilter edge case: "ERROR \[(auth|db)\] id=(\d+)" on "ERR ERROR [db] id=901"
  let p39b: [u8; 28] = [
    69u8, 82u8, 82u8, 79u8, 82u8, 32u8, 92u8, 91u8, 40u8, 97u8, 117u8, 116u8, 104u8, 124u8, 100u8, 98u8, 41u8, 92u8, 93u8,
    32u8, 105u8, 100u8, 61u8, 40u8, 92u8, 100u8, 43u8, 41u8
  ]
  let t39: [u8; 21] = [
    69u8, 82u8, 82u8, 32u8, 69u8, 82u8, 82u8, 79u8, 82u8, 32u8, 91u8, 100u8, 98u8, 93u8, 32u8, 105u8, 100u8, 61u8, 57u8, 48u8, 49u8
  ]
  run_one_vec(39i32, 0i32, 0i32, &p39b, 28usize, &t39, 21usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V40: ReDoS match case "(a+)+b" on "aaaaaaaaaaaaaaaaaaaaaab" (22 a's + b) -> (0,23) (0,22)
  let p40: [u8; 7] = [40u8, 97u8, 43u8, 41u8, 43u8, 98u8, 0u8] // "(a+)+b" len=6
  let mut t40: [u8; 23] = [97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 98u8]
  run_one_vec(40i32, 0i32, 0i32, &p40, 6usize, &t40, 23usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V41: ReDoS non-match case "(a+)+b" on 18 a's -> NONE (fast even in Python so parity check is instant)
  let t41: [u8; 18] = [97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8, 97u8]
  run_one_vec(41i32, 0i32, 0i32, &p40, 6usize, &t41, 18usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V42: invalid syntax unclosed paren "(abc" -> ERR_OK
  let p42: [u8; 4] = [40u8, 97u8, 98u8, 99u8]
  run_one_vec(42i32, 3i32, 0i32, &p42, 4usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V43: invalid syntax unclosed class "[a-z" -> ERR_OK
  let p43: [u8; 4] = [91u8, 97u8, 45u8, 122u8]
  run_one_vec(43i32, 3i32, 0i32, &p43, 4usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V44: invalid syntax reversed range "[z-a]" -> ERR_OK
  let p44: [u8; 5] = [91u8, 122u8, 45u8, 97u8, 93u8]
  run_one_vec(44i32, 3i32, 0i32, &p44, 5usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // V45: invalid syntax nothing to repeat "*abc" -> ERR_OK
  let p45: [u8; 4] = [42u8, 97u8, 98u8, 99u8]
  run_one_vec(45i32, 3i32, 0i32, &p45, 4usize, &empty, 0usize, &empty, 0usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out, pos_box, digest_box, tmp_out, line_buf)

  // Emit SELFTEST_DIGEST line
  let mut p: usize = flush_if_near_full(out, pos_box[0], 64usize)
  p = b_push_str(out, p, "SELFTEST_DIGEST=")
  p = b_push_hex64(out, p, digest_box[0])
  p = b_push(out, p, 10u8)
  let _fl = flush_stdout(out, p)
  }
  return 0i32
}

// ---------- ReDoS Torture Benchmark ----------

fn run_redos(
  color_on: i32,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32], class_bits: &mut [u64],
  ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  pf: &mut [i32], start_bits: &mut [u64], prefix_bytes: &mut [u8],
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32], stk_pc: &mut [i32],
  pat_buf: &mut [u8], txt_buf: &mut [u8], out: &mut [u8]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(prefix_bytes.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
{
  region r_rd {
  let mut spn = alloc<i32>(2usize) in r_rd
  let mut p: usize = 0usize
  p = b_c_purple(out, p, color_on)
  p = b_push_str(out, p, "Phase Regex -- Linear-Time ReDoS Torture Suite (O(M*N))\n")
  p = b_ansi_reset(out, p, color_on)

  // Family 1: (a+)+b on "a" * n (no 'b', worst-case non-match)
  let p1_len: usize = copy_str_to_buf(pat_buf, "(a+)+b")
  let _rc1: i32 = compile_regex(pat_buf, p1_len, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
  let ns1: [usize; 7] = [20usize, 24usize, 28usize, 30usize, 100usize, 1000usize, 10000usize]
  let mut k: usize = 0usize
  while k < 7usize {
    let n: usize = ns1[k]
    let mut i: usize = 0usize
    while i < n && i < txt_buf.len() {
      if i < txt_buf.len() { txt_buf[i] = 97u8 }
      i = i + 1usize
    }
    spn[0] = -1i32; spn[1] = -1i32
    let t0: u64 = now_ns()
    let hit: i32 = nfa_find_span(
      op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
      txt_buf, n, 0usize, 0i32, 0i32,
      c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
    )
    let t1: u64 = now_ns()
    p = flush_if_near_full(out, p, 128usize)
    p = b_c_cyan(out, p, color_on)
    p = b_push_str(out, p, "REDOS (a+)+b   n=")
    p = b_push_u64(out, p, n as u64)
    p = b_ansi_reset(out, p, color_on)
    p = b_push_str(out, p, " matched=")
    p = b_push_i64(out, p, hit as i64)
    p = b_push_str(out, p, " time_us=")
    p = b_push_us1(out, p, t1 - t0)
    p = b_push_str(out, p, " time_ms=")
    p = b_push_ms3(out, p, t1 - t0)
    p = b_push(out, p, 10u8)
    k = k + 1usize
  }

  // Family 2: a?^n a^n on "a" * n (exact match, classic Russ Cox Thompson NFA benchmark)
  let ns2: [usize; 6] = [20usize, 24usize, 28usize, 30usize, 100usize, 500usize]
  let mut j: usize = 0usize
  while j < 6usize {
    let n: usize = ns2[j]
    let mut pl: usize = 0usize
    let mut i: usize = 0usize
    while i < n && pl + 2usize <= pat_buf.len() {
      pat_buf[pl] = 97u8
      pat_buf[pl + 1usize] = 63u8
      pl = pl + 2usize
      i = i + 1usize
    }
    i = 0usize
    while i < n && pl < pat_buf.len() {
      if pl < pat_buf.len() { pat_buf[pl] = 97u8 }
      pl = pl + 1usize
      i = i + 1usize
    }
    i = 0usize
    while i < n && i < txt_buf.len() {
      if i < txt_buf.len() { txt_buf[i] = 97u8 }
      i = i + 1usize
    }

    let t0: u64 = now_ns()
    let rc2: i32 = compile_regex(pat_buf, pl, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
    spn[0] = -1i32; spn[1] = -1i32
    let hit: i32 = if rc2 == 0i32 {
      nfa_find_span(
        op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
        txt_buf, n, 0usize, 0i32, 0i32,
        c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
      )
    } else { -1i32 }
    let t1: u64 = now_ns()
    p = flush_if_near_full(out, p, 128usize)
    p = b_c_blue(out, p, color_on)
    p = b_push_str(out, p, "REDOS a?^na^n  n=")
    p = b_push_u64(out, p, n as u64)
    p = b_ansi_reset(out, p, color_on)
    p = b_push_str(out, p, " matched=")
    p = b_push_i64(out, p, hit as i64)
    p = b_push_str(out, p, " span=")
    p = b_push_i64(out, p, spn[0] as i64)
    p = b_push(out, p, 46u8)
    p = b_push(out, p, 46u8)
    p = b_push_i64(out, p, spn[1] as i64)
    p = b_push_str(out, p, " time_us=")
    p = b_push_us1(out, p, t1 - t0)
    p = b_push_str(out, p, " time_ms=")
    p = b_push_ms3(out, p, t1 - t0)
    p = b_push(out, p, 10u8)
    j = j + 1usize
  }

  let _fl = flush_stdout(out, p)
  }
  return 0i32
}

// ---------- Demo ----------

fn run_demo(
  color_on: i32,
  op: &mut [u8], arg1: &mut [i32], arg2: &mut [i32], class_bits: &mut [u64],
  ucls_meta: &mut [i32], ucls_ranges: &mut [u32],
  pf: &mut [i32], start_bits: &mut [u64], prefix_bytes: &mut [u8],
  c_pc: &mut [i32], c_st: &mut [i32], n_pc: &mut [i32], n_st: &mut [i32],
  c_caps: &mut [i32], n_caps: &mut [i32],
  vis: &mut [u32], gen_box: &mut [u32], work_caps: &mut [i32],
  stk_pc: &mut [i32], stk_kind: &mut [u8], stk_slot: &mut [i32], stk_old: &mut [i32],
  pat_buf: &mut [u8], txt_buf: &mut [u8], out: &mut [u8]
) -> i32
  requires(pf.len() >= 8usize)
  requires(start_bits.len() >= 4usize)
  requires(prefix_bytes.len() >= 8usize)
  requires(gen_box.len() >= 1usize)
{
  // Run live proof examples before printing the demo
  // 1. Capture + replace on a real server log line
  // "ERROR \[(\w+)\] req=(\d+) lat=(\d+)ms" (37 bytes)
  let lp37: [u8; 37] = [
    69u8, 82u8, 82u8, 79u8, 82u8, 32u8, 92u8, 91u8, 40u8, 92u8, 119u8, 43u8, 41u8, 92u8, 93u8, 32u8,
    114u8, 101u8, 113u8, 61u8, 40u8, 92u8, 100u8, 43u8, 41u8, 32u8, 108u8, 97u8, 116u8, 61u8, 40u8, 92u8, 100u8, 43u8, 41u8, 109u8, 115u8
  ]
  let sample_log: [u8; 34] = [
    69u8, 82u8, 82u8, 79u8, 82u8, 32u8, 91u8, 97u8, 117u8, 116u8, 104u8, 93u8, 32u8,
    114u8, 101u8, 113u8, 61u8, 56u8, 52u8, 57u8, 50u8, 32u8, 108u8, 97u8, 116u8, 61u8, 52u8, 49u8, 50u8, 109u8, 115u8, 32u8, 111u8, 107u8
  ]
  region r_dm {
  let _c0 = compile_regex(&lp37[0..37], 37usize, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
  let mut caps = alloc<i32>(32usize) in r_dm
  for ci in 0usize..32usize { caps[ci] = -1i32 }
  let _h0 = regex_find_first(
    op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
    &sample_log[0..34], 34usize, 0usize, 0i32, 1i32,
    c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
    stk_pc, stk_kind, stk_slot, stk_old, caps
  )

  // 2. Live ReDoS torture: a?^100 a^100 and (a+)+b on n=1000
  let mut pl: usize = 0usize
  let mut i: usize = 0usize
  while i < 100usize && pl + 1usize < pat_buf.len() {
    if pl < pat_buf.len() { pat_buf[pl] = 97u8 }
    if pl + 1usize < pat_buf.len() { pat_buf[pl + 1usize] = 63u8 }
    pl = pl + 2usize
    i = i + 1usize
  }
  i = 0usize
  while i < 100usize && pl < pat_buf.len() {
    if pl < pat_buf.len() { pat_buf[pl] = 97u8 }
    pl = pl + 1usize
    i = i + 1usize
  }
  i = 0usize
  while i < 100usize && i < txt_buf.len() {
    if i < txt_buf.len() { txt_buf[i] = 97u8 }
    i = i + 1usize
  }
  let t0: u64 = now_ns()
  let _c1 = compile_regex(pat_buf, pl, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
  let mut sp1 = alloc<i32>(2usize) in r_dm
  sp1[0] = -1i32; sp1[1] = -1i32
  let _h1 = nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, txt_buf, 100usize, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, sp1)
  let t1: u64 = now_ns()

  let evil_len: usize = copy_str_to_buf(pat_buf, "(a+)+b")
  i = 0usize
  while i < 1000usize { txt_buf[i] = 97u8; i = i + 1usize }
  let t2: u64 = now_ns()
  let _c2 = compile_regex(pat_buf, evil_len, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
  let mut sp2 = alloc<i32>(2usize) in r_dm
  sp2[0] = -1i32; sp2[1] = -1i32
  let _h2 = nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, txt_buf, 1000usize, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, sp2)
  let t3: u64 = now_ns()

  if color_on != 0i32 {
    let mut p: usize = 0usize
    p = b_c_purple(out, p, 1i32)
    let _w0 = flush_stdout(out, p)
  }
  print_str("================================================================")
  print_str("  PHASE REGEX  |  Fast text search that can never freeze")
  print_str("================================================================")
  if color_on != 0i32 {
    let mut p: usize = 0usize
    p = b_ansi_reset(out, p, 1i32)
    let _w1 = flush_stdout(out, p)
  }

  print_str("")
  if color_on != 0i32 { let mut p: usize = b_c_cyan(out, 0usize, 1i32); let _w = flush_stdout(out, p) }
  print_str("1. Normal regex engines guess and backtrack -- one bad pattern can freeze your app.")
  if color_on != 0i32 { let mut p: usize = b_ansi_reset(out, 0usize, 1i32); let _w = flush_stdout(out, p) }
  print_str("   Phase Regex tracks every live path side-by-side in one forward pass (Thompson NFA / PikeVM).")
  print_str("   It never rewinds, so worst-case time stays strictly linear.")

  print_str("")
  if color_on != 0i32 { let mut p: usize = b_c_blue(out, 0usize, 1i32); let _w = flush_stdout(out, p) }
  print_str("2. Daily-driver search, capture groups, and replace -- zero dependencies, tiny binary.")
  if color_on != 0i32 { let mut p: usize = b_ansi_reset(out, 0usize, 1i32); let _w = flush_stdout(out, p) }
  let mut p: usize = 0usize
  p = b_push_str(out, p, "   Live capture: service=")
  if caps[2] >= 0i32 && caps[3] >= caps[2] {
    p = b_push_slice(out, p, &sample_log[0..34], caps[2] as usize, caps[3] as usize)
  }
  p = b_push_str(out, p, " req=")
  if caps[4] >= 0i32 && caps[5] >= caps[4] {
    p = b_push_slice(out, p, &sample_log[0..34], caps[4] as usize, caps[5] as usize)
  }
  p = b_push_str(out, p, " lat=")
  if caps[6] >= 0i32 && caps[7] >= caps[6] {
    p = b_push_slice(out, p, &sample_log[0..34], caps[6] as usize, caps[7] as usize)
  }
  p = b_push_str(out, p, "ms\n")
  let _w2 = flush_stdout(out, p)

  print_str("")
  if color_on != 0i32 { let mut p2: usize = b_c_amber(out, 0usize, 1i32); let _w = flush_stdout(out, p2) }
  print_str("3. Live ReDoS proof -- patterns that stall Python re for years finish here in microseconds:")
  if color_on != 0i32 { let mut p2: usize = b_ansi_reset(out, 0usize, 1i32); let _w = flush_stdout(out, p2) }
  p = 0usize
  p = b_push_str(out, p, "   a?^100 a^100 matched in ")
  p = b_push_us1(out, p, t1 - t0)
  p = b_push_str(out, p, " us\n")
  p = b_push_str(out, p, "   (a+)+b on 1000 a's finished in ")
  p = b_push_us1(out, p, t3 - t2)
  p = b_push_str(out, p, " us\n")
  let _w3 = flush_stdout(out, p)
  }
  return 0i32
}

fn print_usage() -> () {
  print_str("phase_regex -- Pure-Phase linear-time Thompson NFA / PikeVM regex engine")
  print_str("")
  print_str("Usage:")
  print_str("  phase_regex find <pattern> <text> [--multiline] [--no-color]")
  print_str("  phase_regex findall <pattern> <text> [--multiline] [--no-color]")
  print_str("  phase_regex count <pattern> <text> [--multiline] [--no-color]")
  print_str("  phase_regex submatch <pattern> <text> [--multiline] [--no-color]")
  print_str("  phase_regex replace <pattern> <repl> <text> [--multiline] [--no-color]")
  print_str("  phase_regex search-file <pattern> <path> [--mode count|lines|findall|replace|grep-c]")
  print_str("              [--repl <repl>] [--multiline] [--whole] [--limit N] [--no-color]")
  print_str("  phase_regex redos [--no-color]")
  print_str("  phase_regex selftest [--no-color]")
  print_str("  phase_regex demo [--no-color]")
  print_str("")
  print_str("Env: non-empty NO_COLOR (e.g. NO_COLOR=1) disables ANSI colors.")
}

// ---------- Main Entrypoint (All Memory Bounded Inside One Phase Region) ----------

fn main() -> i32 {
  region r {
    let argc: i64 = cli_arg_count()
    if argc < 2i64 {
      print_usage()
      return 0i32
    }

    // Flat region-allocated NFA + VM + I/O buffers (zero dynamic heap churn)
    let mut op = alloc<u8>(8192usize) in r
    let mut arg1 = alloc<i32>(8192usize) in r
    let mut arg2 = alloc<i32>(8192usize) in r
    let mut class_bits = alloc<u64>(1024usize) in r // 256 classes * 4 u64s
    let mut ucls_meta = alloc<i32>(1025usize) in r // 256 * 4 metadata + [1024] range cursor
    let mut ucls_ranges = alloc<u32>(8192usize) in r // up to 4096 Unicode (lo, hi) ranges
    let mut pf = alloc<i32>(8usize) in r
    let mut start_bits = alloc<u64>(4usize) in r
    let mut prefix_bytes = alloc<u8>(8usize) in r

    let mut c_pc = alloc<i32>(8192usize) in r
    let mut c_st = alloc<i32>(8192usize) in r
    let mut n_pc = alloc<i32>(8192usize) in r
    let mut n_st = alloc<i32>(8192usize) in r
    let mut need_caps: bool = true
    let mut early_cmd_n: i64 = cli_arg_bytes(1usize, op)
    if early_cmd_n == 11i64 && eq_str_s(op, 11usize, "search-file") {
      need_caps = false
      let mut ai_e: usize = 2usize
      while ai_e < argc {
        let an_e: i64 = cli_arg_bytes(ai_e, op)
        if an_e == 6i64 && eq_str_s(op, 6usize, "--mode") && ai_e + 1usize < argc {
          let vn_e: i64 = cli_arg_bytes(ai_e + 1usize, op)
          if (vn_e == 7i64 && eq_str_s(op, 7usize, "findall")) || (vn_e == 7i64 && eq_str_s(op, 7usize, "replace")) {
            need_caps = true
          }
          ai_e = ai_e + 1usize
        }
        ai_e = ai_e + 1usize
      }
    }
    let cap_arena_n: usize = if need_caps { 262144usize } else { 1usize }
    let mut c_caps = alloc<i32>(cap_arena_n) in r // 8192 * 32 slots when needed
    let mut n_caps = alloc<i32>(cap_arena_n) in r
    let mut vis = alloc<u32>(8192usize) in r
    let mut gen_box = alloc<u32>(1usize) in r
    gen_box[0] = 1u32
    let mut work_caps = alloc<i32>(32usize) in r
    let aux_stk_n: usize = if need_caps { 16384usize } else { 1usize }
    let mut stk_pc = alloc<i32>(16384usize) in r
    let mut stk_kind = alloc<u8>(aux_stk_n) in r
    let mut stk_slot = alloc<i32>(aux_stk_n) in r
    let mut stk_old = alloc<i32>(aux_stk_n) in r

    let mut cmd_buf = alloc<u8>(64usize) in r
    let mut arg_buf = alloc<u8>(65536usize) in r
    let mut pat_buf = alloc<u8>(16384usize) in r
    let aux_buf_n: usize = if need_caps { 65536usize } else { 1usize }
    let mut txt_buf = alloc<u8>(aux_buf_n) in r
    let mut repl_buf = alloc<u8>(16384usize) in r
    let mut path_buf = alloc<u8>(4096usize) in r
    let mut out_buf = alloc<u8>(65536usize) in r
    let mut tmp_out = alloc<u8>(aux_buf_n) in r
    let mut line_buf = alloc<u8>(512usize) in r

    let cmd_n_i64: i64 = cli_arg_bytes(1usize, cmd_buf)
    if cmd_n_i64 <= 0i64 {
      print_usage()
      return 1i32
    }
    let cmd_n: usize = cmd_n_i64 as usize

    if eq_str_s(cmd_buf, cmd_n, "--help") || eq_str_s(cmd_buf, cmd_n, "-h") {
      print_usage()
      return 0i32
    }

    let mut cmd_id: i32 = -1i32
    if eq_str_s(cmd_buf, cmd_n, "find") { cmd_id = 0i32 }
    else if eq_str_s(cmd_buf, cmd_n, "findall") { cmd_id = 1i32 }
    else if eq_str_s(cmd_buf, cmd_n, "count") { cmd_id = 2i32 }
    else if eq_str_s(cmd_buf, cmd_n, "submatch") { cmd_id = 3i32 }
    else if eq_str_s(cmd_buf, cmd_n, "replace") { cmd_id = 4i32 }
    else if eq_str_s(cmd_buf, cmd_n, "search-file") { cmd_id = 5i32 }
    else if eq_str_s(cmd_buf, cmd_n, "redos") { cmd_id = 6i32 }
    else if eq_str_s(cmd_buf, cmd_n, "selftest") { cmd_id = 7i32 }
    else if eq_str_s(cmd_buf, cmd_n, "demo") { cmd_id = 8i32 }

    if cmd_id < 0i32 {
      write_err_s("ERR: unknown command (-h)\n")
      return 2i32
    }

    // Parse remaining arguments (positional + flags; reject unknown flags strictly)
    let mut color_on: i32 = if no_color_env() { 0i32 } else { 1i32 }
    let mut multiline: i32 = 0i32
    let mut file_mode: i32 = 0i32 // 0=count, 1=lines, 2=findall, 3=replace, 4=grep-c
    let mut whole_file: i32 = 0i32
    let mut limit_n: u64 = 0u64

    let mut pat_len: usize = 0usize
    let mut txt_len: usize = 0usize
    let mut repl_len: usize = 0usize
    let mut path_len: usize = 0usize
    let mut pos_idx: i32 = 0i32

    let mut ai: usize = 2usize
    while (ai as i64) < argc {
      let an_i64: i64 = cli_arg_bytes(ai, arg_buf)
      let an: usize = if an_i64 > 0i64 { an_i64 as usize } else { 0usize }
      let is_flag: bool = an >= 2usize && arg_buf[0] == 45u8 && (cmd_id >= 6i32 || (cmd_id == 5i32 && pos_idx >= 2i32) || (cmd_id == 4i32 && pos_idx >= 3i32) || (cmd_id <= 3i32 && pos_idx >= 2i32))
      if is_flag {
        if eq_str_s(arg_buf, an, "--no-color") {
          color_on = 0i32
        } else if eq_str_s(arg_buf, an, "--multiline") || eq_str_s(arg_buf, an, "-m") {
          multiline = 1i32
        } else if eq_str_s(arg_buf, an, "--whole") && cmd_id == 5i32 {
          whole_file = 1i32
        } else if eq_str_s(arg_buf, an, "--mode") && cmd_id == 5i32 && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i64: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i64 > 0i64 { vn_i64 as usize } else { 0usize }
          if eq_str_s(arg_buf, vn, "count") { file_mode = 0i32 }
          else if eq_str_s(arg_buf, vn, "lines") { file_mode = 1i32 }
          else if eq_str_s(arg_buf, vn, "findall") { file_mode = 2i32 }
          else if eq_str_s(arg_buf, vn, "replace") { file_mode = 3i32 }
          else if eq_str_s(arg_buf, vn, "grep-c") { file_mode = 4i32 }
          else {
            write_err_s("ERR: invalid mode\n")
            return 2i32
          }
        } else if eq_str_s(arg_buf, an, "--repl") && cmd_id == 5i32 && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i64: i64 = cli_arg_bytes(ai, repl_buf)
          repl_len = if vn_i64 > 0i64 { vn_i64 as usize } else { 0usize }
        } else if eq_str_s(arg_buf, an, "--limit") && cmd_id == 5i32 && ((ai + 1usize) as i64) < argc {
          ai = ai + 1usize
          let vn_i64: i64 = cli_arg_bytes(ai, arg_buf)
          let vn: usize = if vn_i64 > 0i64 { vn_i64 as usize } else { 0usize }
          let mut ok_b = alloc<i32>(1usize) in r
          ok_b[0] = 0i32
          limit_n = parse_u64_strict(arg_buf, vn, ok_b)
          if ok_b[0] == 0i32 {
            write_err_s("ERR: invalid limit\n")
            return 2i32
          }
        } else {
          write_err_s("ERR: unknown flag\n")
          return 2i32
        }
      } else {
        // Positional argument
        if cmd_id <= 3i32 {
          if pos_idx == 0i32 {
            pat_len = str_to_bytes_copy(pat_buf, &arg_buf[0..an])
          } else if pos_idx == 1i32 {
            txt_len = str_to_bytes_copy(txt_buf, &arg_buf[0..an])
          } else {
            write_err_s("ERR: too many args\n")
            return 2i32
          }
        } else if cmd_id == 4i32 {
          if pos_idx == 0i32 {
            pat_len = str_to_bytes_copy(pat_buf, &arg_buf[0..an])
          } else if pos_idx == 1i32 {
            repl_len = str_to_bytes_copy(repl_buf, &arg_buf[0..an])
          } else if pos_idx == 2i32 {
            txt_len = str_to_bytes_copy(txt_buf, &arg_buf[0..an])
          } else {
            write_err_s("ERR: too many args\n")
            return 2i32
          }
        } else if cmd_id == 5i32 {
          if pos_idx == 0i32 {
            pat_len = str_to_bytes_copy(pat_buf, &arg_buf[0..an])
          } else if pos_idx == 1i32 {
            path_len = str_to_bytes_copy(path_buf, &arg_buf[0..an])
          } else {
            write_err_s("ERR: too many args\n")
            return 2i32
          }
        } else {
          write_err_s("ERR: too many args\n")
          return 2i32
        }
        pos_idx = pos_idx + 1i32
      }
      ai = ai + 1usize
    }

    // Dispatch special commands first
    if cmd_id == 6i32 {
      return run_redos(color_on, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, pat_buf, txt_buf, out_buf)
    }
    if cmd_id == 7i32 {
      return run_selftest(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, out_buf, tmp_out, line_buf)
    }
    if cmd_id == 8i32 {
      return run_demo(color_on, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, pat_buf, txt_buf, out_buf)
    }

    // Validate required positional counts
    if (cmd_id <= 3i32 && pos_idx < 2i32) || (cmd_id == 4i32 && pos_idx < 3i32) || (cmd_id == 5i32 && pos_idx < 2i32) {
      let em: [u8; 20] = [69u8, 82u8, 82u8, 58u8, 32u8, 109u8, 105u8, 115u8, 115u8, 105u8, 110u8, 103u8, 32u8, 97u8, 114u8, 103u8, 115u8, 10u8, 0u8, 0u8]
      write_err(&em[0..18])
      return 2i32
    }

    // Strict RFC 3629 UTF-8 validation on pattern (fail closed)
    let pat_is_ascii: bool = is_ascii_buf(pat_buf, pat_len)
    if !pat_is_ascii && !validate_utf8(pat_buf, pat_len) {
      write_err_s("ERR: invalid UTF-8 in pattern\n")
      return 2i32
    }

    // Strict RFC 3629 UTF-8 validation on inline input text (fail closed)
    let mut txt_is_ascii: bool = true
    if cmd_id <= 4i32 {
      txt_is_ascii = is_ascii_buf(txt_buf, txt_len)
      if !txt_is_ascii && !validate_utf8(txt_buf, txt_len) {
        write_err_s("ERR: invalid UTF-8 in input\n")
        return 2i32
      }
    }
    let use_utf8_inline: bool = !pat_is_ascii || !txt_is_ascii

    // Compile regex pattern
    let rc: i32 = compile_regex(pat_buf, pat_len, op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, start_bits, prefix_bytes, vis, stk_pc)
    if rc < 0i32 {
      let em: [u8; 25] = [69u8, 82u8, 82u8, 58u8, 32u8, 105u8, 110u8, 118u8, 97u8, 108u8, 105u8, 100u8, 32u8, 114u8, 101u8, 103u8, 101u8, 120u8, 32u8, 115u8, 121u8, 110u8, 116u8, 97u8, 120u8]
      write_err(&em[0..25])
      let nl: [u8; 1] = [10u8]
      write_err(&nl[0..1])
      return 2i32
    }

    let ng: usize = pf[1] as usize
    let mut caps = alloc<i32>(32usize) in r
    for ci in 0usize..32usize { caps[ci] = -1i32 }

    // cmd_id == 0: find
    if cmd_id == 0i32 {
      let hit: i32 = if use_utf8_inline {
        regex_find_first_utf8(
          op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
          txt_buf, txt_len, 0usize, multiline, 1i32,
          c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
          stk_pc, stk_kind, stk_slot, stk_old, caps
        )
      } else {
        regex_find_first(
          op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
          txt_buf, txt_len, 0usize, multiline, 1i32,
          c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
          stk_pc, stk_kind, stk_slot, stk_old, caps
        )
      }
      let mut p: usize = 0usize
      if hit == 0i32 {
        let nm: [u8; 5] = [78u8, 79u8, 78u8, 69u8, 10u8]
        p = b_push_cstr(out_buf, p, &nm[0..5])
        let _fl = flush_stdout(out_buf, p)
        return 1i32
      }
      p = b_push_i64(out_buf, p, caps[0] as i64)
      p = b_push(out_buf, p, 44u8)
      p = b_push_i64(out_buf, p, caps[1] as i64)
      p = b_push(out_buf, p, 9u8)
      p = b_push_slice(out_buf, p, txt_buf, caps[0] as usize, caps[1] as usize)
      p = b_push(out_buf, p, 10u8)
      let _fl = flush_stdout(out_buf, p)
      return 0i32
    }

    // cmd_id == 1: findall
    if cmd_id == 1i32 {
      let mut cur: usize = 0usize
      let mut p: usize = 0usize
      let mut cnt: usize = 0usize
      while cur <= txt_len {
        let hit: i32 = if use_utf8_inline {
          regex_find_first_utf8(
            op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
            txt_buf, txt_len, cur, multiline, 0i32,
            c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
            stk_pc, stk_kind, stk_slot, stk_old, caps
          )
        } else {
          regex_find_first(
            op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
            txt_buf, txt_len, cur, multiline, 0i32,
            c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
            stk_pc, stk_kind, stk_slot, stk_old, caps
          )
        }
        if hit == 0i32 { break }
        let ms: usize = caps[0] as usize
        let me: usize = caps[1] as usize
        p = flush_if_near_full(out_buf, p, (me - ms) + 32usize)
        p = b_push_i64(out_buf, p, caps[0] as i64)
        p = b_push(out_buf, p, 44u8)
        p = b_push_i64(out_buf, p, caps[1] as i64)
        p = b_push(out_buf, p, 9u8)
        p = b_push_slice(out_buf, p, txt_buf, ms, me)
        p = b_push(out_buf, p, 10u8)
        cnt = cnt + 1usize
        cur = if me > ms { me } else { me + next_cp_byte_step(txt_buf, txt_len, me, use_utf8_inline) }
      }
      let _fl = flush_stdout(out_buf, p)
      return if cnt > 0usize { 0i32 } else { 1i32 }
    }

    // cmd_id == 2: count
    if cmd_id == 2i32 {
      let mut cur: usize = 0usize
      let mut cnt: u64 = 0u64
      let mut spn = alloc<i32>(2usize) in r
      spn[0] = -1i32; spn[1] = -1i32
      while cur <= txt_len {
        let hit: i32 = if use_utf8_inline {
          nfa_find_span_utf8(
            op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
            txt_buf, txt_len, cur, multiline, 0i32,
            c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
          )
        } else {
          nfa_find_span(
            op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
            txt_buf, txt_len, cur, multiline, 0i32,
            c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
          )
        }
        if hit == 0i32 { break }
        cnt = cnt + 1u64
        let ms: usize = spn[0] as usize
        let me: usize = spn[1] as usize
        cur = if me > ms { me } else { me + next_cp_byte_step(txt_buf, txt_len, me, use_utf8_inline) }
      }
      let mut p: usize = b_push_u64(out_buf, 0usize, cnt)
      p = b_push(out_buf, p, 10u8)
      let _fl = flush_stdout(out_buf, p)
      return 0i32
    }

    // cmd_id == 3: submatch
    if cmd_id == 3i32 {
      let hit: i32 = if use_utf8_inline {
        regex_find_first_utf8(
          op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
          txt_buf, txt_len, 0usize, multiline, 1i32,
          c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
          stk_pc, stk_kind, stk_slot, stk_old, caps
        )
      } else {
        regex_find_first(
          op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
          txt_buf, txt_len, 0usize, multiline, 1i32,
          c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
          stk_pc, stk_kind, stk_slot, stk_old, caps
        )
      }
      let mut p: usize = 0usize
      if hit == 0i32 {
        let nm: [u8; 5] = [78u8, 79u8, 78u8, 69u8, 10u8]
        p = b_push_cstr(out_buf, p, &nm[0..5])
        let _fl = flush_stdout(out_buf, p)
        return 1i32
      }
      let mut g: usize = 0usize
      while g <= ng {
        let gs: i32 = caps[g * 2usize]
        let ge: i32 = caps[g * 2usize + 1usize]
        p = b_push(out_buf, p, 36u8)
        p = b_push_u64(out_buf, p, g as u64)
        p = b_push(out_buf, p, 58u8)
        p = b_push_i64(out_buf, p, gs as i64)
        p = b_push(out_buf, p, 44u8)
        p = b_push_i64(out_buf, p, ge as i64)
        p = b_push(out_buf, p, 9u8)
        if gs >= 0i32 && ge >= gs {
          p = b_push_slice(out_buf, p, txt_buf, gs as usize, ge as usize)
        } else {
          let u_none: [u8; 4] = [78u8, 79u8, 78u8, 69u8]
          p = b_push_cstr(out_buf, p, &u_none[0..4])
        }
        p = b_push(out_buf, p, 10u8)
        g = g + 1usize
      }
      let _fl = flush_stdout(out_buf, p)
      return 0i32
    }

    // cmd_id == 4: replace
    if cmd_id == 4i32 {
      let mut cur: usize = 0usize
      let mut last_copy: usize = 0usize
      let mut p: usize = 0usize
      while cur <= txt_len {
        let hit: i32 = if use_utf8_inline {
          regex_find_first_utf8(
            op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
            txt_buf, txt_len, cur, multiline, 1i32,
            c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
            stk_pc, stk_kind, stk_slot, stk_old, caps
          )
        } else {
          regex_find_first(
            op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
            txt_buf, txt_len, cur, multiline, 1i32,
            c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
            stk_pc, stk_kind, stk_slot, stk_old, caps
          )
        }
        if hit == 0i32 { break }
        let ms: usize = caps[0] as usize
        let me: usize = caps[1] as usize
        p = flush_if_near_full(out_buf, p, (ms - last_copy) + repl_len + 256usize)
        p = b_push_slice(out_buf, p, txt_buf, last_copy, ms)
        p = expand_replacement(repl_buf, repl_len, txt_buf, ng, caps, out_buf, p)
        last_copy = me
        if me > ms {
          cur = me
        } else {
          if me < txt_len {
            let step: usize = next_cp_byte_step(txt_buf, txt_len, me, use_utf8_inline)
            p = b_push_slice(out_buf, p, txt_buf, me, me + step)
            last_copy = me + step
            cur = me + step
          } else {
            cur = me + 1usize
          }
        }
      }
      p = flush_if_near_full(out_buf, p, (txt_len - last_copy) + 8usize)
      p = b_push_slice(out_buf, p, txt_buf, last_copy, txt_len)
      p = b_push(out_buf, p, 10u8)
      let _fl = flush_stdout(out_buf, p)
      return 0i32
    }

    // cmd_id == 5: search-file (streaming 64 KiB O(1)-RAM POSIX open/read/close)
    let mut fsz: usize = 0usize
    let mut total_bytes_read: u64 = 0u64

    let t_start: u64 = now_ns()
    let mut match_cnt: u64 = 0u64
    let mut line_cnt: u64 = 0u64
    let mut digest: u64 = 14695981039346656037u64
    let mut out_bytes_cnt = alloc<u64>(1usize) in r
    out_bytes_cnt[0] = 0u64
    let mut spn = alloc<i32>(2usize) in r
    spn[0] = -1i32; spn[1] = -1i32

    if whole_file != 0i32 {
      let rfd: i32 = open_readonly_fd(path_buf, path_len)
      if rfd < 0i32 {
        let em: [u8; 24] = [69u8, 82u8, 82u8, 58u8, 32u8, 99u8, 97u8, 110u8, 110u8, 111u8, 116u8, 32u8, 111u8, 112u8, 101u8, 110u8, 32u8, 102u8, 105u8, 108u8, 101u8, 10u8, 0u8, 0u8]
        write_err(&em[0..22])
        return 1i32
      }
      let mut st_f: [u64; 8] = [0u64; 8]
      if fstat_fields(rfd, &mut st_f) != 0i32 || (st_f[1usize] & 61440u64) == 16384u64 {
        let _cl: i32 = close_fd(rfd)
        write_err_s("ERR: cannot stat or read directory\n")
        return 1i32
      }
      fsz = st_f[4usize] as usize
      total_bytes_read = fsz as u64
      let mut fbuf = alloc<u8>(fsz + 1usize) in r
      let mut got_tot: usize = 0usize
      while got_tot < fsz {
        let rem: usize = fsz - got_tot
        let rd: i64 = read_fd_range(rfd, &mut fbuf[got_tot..(got_tot + rem)], rem)
        if rd < 0i64 {
          let _cl: i32 = close_fd(rfd)
          write_err_s("ERR: read failed\n")
          return 1i32
        }
        if rd == 0i64 { break }
        got_tot = got_tot + (rd as usize)
      }
      let _cl: i32 = close_fd(rfd)
      fsz = got_tot
      total_bytes_read = fsz as u64
      let wf_is_ascii: bool = is_ascii_buf(fbuf, fsz)
      if !wf_is_ascii && !validate_utf8(fbuf, fsz) {
        write_err_s("ERR: invalid UTF-8 in input\n")
        return 1i32
      }
      let use_utf8_wf: bool = !pat_is_ascii || !wf_is_ascii
      // Whole-file scan
      let mut cur: usize = 0usize
      let mut last_copy: usize = 0usize
      while cur <= fsz {
        if file_mode == 0i32 {
          let hit: i32 = if use_utf8_wf {
            nfa_find_span_utf8(
              op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
              fbuf, fsz, cur, multiline, 0i32,
              c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
            )
          } else {
            nfa_find_span(
              op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
              fbuf, fsz, cur, multiline, 0i32,
              c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
            )
          }
          if hit == 0i32 { break }
          match_cnt = match_cnt + 1u64
          digest = fnv1a_u64(digest, spn[0] as u64)
          digest = fnv1a_u64(digest, spn[1] as u64)
          let ms: usize = spn[0] as usize
          let me: usize = spn[1] as usize
          cur = if me > ms { me } else { me + next_cp_byte_step(fbuf, fsz, me, use_utf8_wf) }
        } else if file_mode == 2i32 {
          let hit: i32 = if use_utf8_wf {
            regex_find_first_utf8(
              op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
              fbuf, fsz, cur, multiline, 1i32,
              c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
              stk_pc, stk_kind, stk_slot, stk_old, caps
            )
          } else {
            regex_find_first(
              op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
              fbuf, fsz, cur, multiline, 1i32,
              c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
              stk_pc, stk_kind, stk_slot, stk_old, caps
            )
          }
          if hit == 0i32 { break }
          match_cnt = match_cnt + 1u64
          let mut g: usize = 0usize
          while g <= ng {
            digest = fnv1a_u64(digest, caps[g * 2usize] as u64)
            digest = fnv1a_u64(digest, caps[g * 2usize + 1usize] as u64)
            g = g + 1usize
          }
          let ms: usize = caps[0] as usize
          let me: usize = caps[1] as usize
          cur = if me > ms { me } else { me + next_cp_byte_step(fbuf, fsz, me, use_utf8_wf) }
        } else if file_mode == 3i32 {
          let hit: i32 = if use_utf8_wf {
            regex_find_first_utf8(
              op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
              fbuf, fsz, cur, multiline, 1i32,
              c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
              stk_pc, stk_kind, stk_slot, stk_old, caps
            )
          } else {
            regex_find_first(
              op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
              fbuf, fsz, cur, multiline, 1i32,
              c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
              stk_pc, stk_kind, stk_slot, stk_old, caps
            )
          }
          if hit == 0i32 { break }
          match_cnt = match_cnt + 1u64
          let ms: usize = caps[0] as usize
          let me: usize = caps[1] as usize
          digest = fnv1a_slice(digest, fbuf, last_copy, ms)
          out_bytes_cnt[0] = out_bytes_cnt[0] + ((ms - last_copy) as u64)
          digest = expand_replacement_hash(repl_buf, repl_len, fbuf, ng, caps, digest, out_bytes_cnt)
          last_copy = me
          if me > ms {
            cur = me
          } else {
            if me < fsz {
              let step: usize = next_cp_byte_step(fbuf, fsz, me, use_utf8_wf)
              digest = fnv1a_slice(digest, fbuf, me, me + step)
              out_bytes_cnt[0] = out_bytes_cnt[0] + (step as u64)
              last_copy = me + step
              cur = me + step
            } else {
              cur = me + 1usize
            }
          }
        } else {
          break
        }
      }
      if file_mode == 3i32 {
        digest = fnv1a_slice(digest, fbuf, last_copy, fsz)
        out_bytes_cnt[0] = out_bytes_cnt[0] + ((fsz - last_copy) as u64)
      }
    } else {
      // True O(1)-RAM streaming line-by-line scan (64 KiB read buffer, no whole-file mmap).
      // Handles partial read() returns, cross-chunk lines, empty files, files without trailing LF,
      // and single lines > 64 KiB up to 64 MiB (fail-closed on I/O errors or > 64 MiB lines).
      let fd: i32 = open_readonly_fd(path_buf, path_len)
      if fd < 0i32 {
        write_err_s("ERR: cannot open file\n")
        return 1i32
      }
      let mut op1_k = alloc<u8>(256usize) in r
      let mut op1_a = alloc<i32>(256usize) in r
      let mut op1_b = alloc<i32>(256usize) in r
      let mut op1_t = alloc<i32>(256usize) in r
      let mut op1_masks = alloc<u64>(512usize) in r
      let use_onepass: i32 = if pat_is_ascii {
        onepass_try_compile(op, arg1, arg2, class_bits, pf, op1_k, op1_a, op1_b, op1_t, op1_masks, vis, stk_pc)
      } else {
        0i32
      }
      // onepass_try_compile writes its own local generation numbers into vis;
      // clear vis before streaming lines so nfa_find_span never skips early lines.
      let vis_lim: usize = if (pf[0] as usize) <= vis.len() { pf[0] as usize } else { vis.len() }
      let mut vzi: usize = 0usize
      while vzi < vis_lim {
        vis[vzi] = 0u32
        vzi = vzi + 1usize
      }
      gen_box[0] = 0u32
      let mut ds_lit_a = alloc<u8>(64usize) in r
      let mut ds_lit_b = alloc<u8>(64usize) in r
      let mut ds_lens = alloc<usize>(2usize) in r
      let use_ds_lit: bool = pat_is_ascii && file_mode == 4i32 &&
        detect_lit_dotstar_lit(op, arg1, arg2, pf, ds_lit_a, ds_lit_b, ds_lens)
      let ds_la: usize = if use_ds_lit { ds_lens[0] } else { 0usize }
      let ds_lb: usize = if use_ds_lit { ds_lens[1] } else { 0usize }
      let num_slots: usize = (ng + 1usize) * 2usize

      let chunk_cap: usize = 65536usize
      let max_long_line: usize = 67108864usize
      let mut cbuf = alloc<u8>(chunk_cap + 4usize) in r
      let mut carry: usize = 0usize
      let mut at_eof: bool = false
      let mut lno: u64 = 0u64
      let mut printed: u64 = 0u64
      let mut op_pos: usize = 0usize

      while !at_eof || carry > 0usize {
        let mut buf_len: usize = carry
        if !at_eof {
          let want: usize = chunk_cap - carry
          let got_i64: i64 = if want > 0usize && carry < cbuf.len() && carry + want <= cbuf.len() {
            read_fd_range(fd, &mut cbuf[carry..(carry + want)], want)
          } else {
            0i64
          }
          if got_i64 < 0i64 {
            let _cl_e: i32 = close_fd(fd)
            write_err_s("ERR: read error\n")
            return 1i32
          }
          if got_i64 == 0i64 {
            at_eof = true
          } else {
            let got: usize = got_i64 as usize
            buf_len = carry + got
            total_bytes_read = total_bytes_read + (got as u64)
          }
        }
        if buf_len == 0usize { break }

        let mut proc_end: usize = buf_len
        if !at_eof {
          // Find last LF so we only process complete lines
          let mut back: usize = buf_len
          let mut found_nl: i32 = 0i32
          while back > 0usize {
            back = back - 1usize
            if cbuf[back] == 10u8 {
              proc_end = back + 1usize
              found_nl = 1i32
              break
            }
          }
          if found_nl == 0i32 && buf_len == chunk_cap {
            // Single line exceeds 64 KiB: read full line inside a scoped region up to 64 MiB.
            let mut next_carry: usize = 0usize
            let mut long_rc: i32 = 0i32
            region lr {
              let mut lcap: usize = 131072usize
              let mut lbuf = alloc<u8>(lcap) in lr
              let mut llen: usize = 0usize
              while llen < buf_len {
                lbuf[llen] = cbuf[llen]
                llen = llen + 1usize
              }
              let mut has_nl_l: bool = false
              let mut line_len_l: usize = llen
              while true {
                if llen >= lcap {
                  if lcap >= max_long_line {
                    long_rc = 2i32
                    break
                  }
                  let mut new_cap: usize = lcap * 2usize
                  if new_cap > max_long_line { new_cap = max_long_line }
                  let mut nbuf = alloc<u8>(new_cap) in lr
                  let mut ki: usize = 0usize
                  while ki < llen {
                    nbuf[ki] = lbuf[ki]
                    ki = ki + 1usize
                  }
                  lbuf = nbuf
                  lcap = new_cap
                }
                let avail_l: usize = lcap - llen
                let want_l: usize = if avail_l < chunk_cap { avail_l } else { chunk_cap }
                let gl_i64: i64 = if llen + want_l <= lbuf.len() {
                  read_fd_range(fd, &mut lbuf[llen..(llen + want_l)], want_l)
                } else {
                  -1i64
                }
                if gl_i64 < 0i64 {
                  long_rc = 1i32
                  break
                }
                if gl_i64 == 0i64 {
                  at_eof = true
                  line_len_l = llen
                  break
                }
                let gl: usize = gl_i64 as usize
                total_bytes_read = total_bytes_read + (gl as u64)
                let end_l: usize = llen + gl
                let nl_pos: usize = find_byte_swar(lbuf, llen, end_l, 10u8)
                if nl_pos < end_l {
                  has_nl_l = true
                  line_len_l = nl_pos
                  let after_start: usize = nl_pos + 1usize
                  let after_len: usize = end_l - after_start
                  let mut ai: usize = 0usize
                  while ai < after_len && ai < chunk_cap {
                    cbuf[ai] = lbuf[after_start + ai]
                    ai = ai + 1usize
                  }
                  next_carry = ai
                  break
                }
                llen = end_l
              }
              if long_rc == 0i32 {
                lno = lno + 1u64
                let ll_is_ascii: bool = is_ascii_buf(&lbuf[0..line_len_l], line_len_l)
                if !ll_is_ascii && !validate_utf8(&lbuf[0..line_len_l], line_len_l) {
                  long_rc = 3i32
                }
                let use_utf8_ll: bool = !pat_is_ascii || !ll_is_ascii
                if long_rc == 0i32 && (file_mode == 1i32 || file_mode == 4i32) {
                  let hit: i32 = if use_utf8_ll {
                    let h0: i32 = nfa_find_span_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &lbuf[0..line_len_l], line_len_l, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
                    if h0 != 0i32 { caps[0] = spn[0]; caps[1] = spn[1] }
                    h0
                  } else if file_mode == 4i32 && use_ds_lit {
                    match_lit_dotstar_lit(&lbuf[0..line_len_l], line_len_l, ds_lit_a, ds_la, ds_lit_b, ds_lb)
                  } else if use_onepass != 0i32 {
                    onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &lbuf[0..line_len_l], line_len_l, 0usize, num_slots, caps)
                  } else {
                    let h0: i32 = nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &lbuf[0..line_len_l], line_len_l, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
                    if h0 != 0i32 { caps[0] = spn[0]; caps[1] = spn[1] }
                    h0
                  }
                  if hit != 0i32 {
                    line_cnt = line_cnt + 1u64
                    if file_mode == 1i32 {
                      match_cnt = match_cnt + 1u64
                      digest = fnv1a_u64(digest, lno)
                      digest = fnv1a_u64(digest, caps[0] as u64)
                      digest = fnv1a_u64(digest, caps[1] as u64)
                    }
                  }
                } else if long_rc == 0i32 && file_mode == 0i32 {
                  let mut cur: usize = 0usize
                  let mut line_hit: i32 = 0i32
                  while cur <= line_len_l {
                    let hit: i32 = if use_utf8_ll {
                      nfa_find_span_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
                    } else {
                      nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
                    }
                    if hit == 0i32 { break }
                    line_hit = 1i32
                    match_cnt = match_cnt + 1u64
                    digest = fnv1a_u64(digest, lno)
                    digest = fnv1a_u64(digest, spn[0] as u64)
                    digest = fnv1a_u64(digest, spn[1] as u64)
                    let ms: usize = spn[0] as usize
                    let me: usize = spn[1] as usize
                    cur = if me > ms { me } else { me + next_cp_byte_step(&lbuf[0..line_len_l], line_len_l, me, use_utf8_ll) }
                  }
                  if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
                } else if long_rc == 0i32 && file_mode == 2i32 {
                  let mut cur: usize = 0usize
                  let mut line_hit: i32 = 0i32
                  while cur <= line_len_l {
                    let hit: i32 = if use_utf8_ll {
                      regex_find_first_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 1i32, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, caps)
                    } else {
                      regex_find_first(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 1i32, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, caps)
                    }
                    if hit == 0i32 { break }
                    line_hit = 1i32
                    match_cnt = match_cnt + 1u64
                    digest = fnv1a_u64(digest, lno)
                    let mut g: usize = 0usize
                    while g <= ng {
                      digest = fnv1a_u64(digest, caps[g * 2usize] as u64)
                      digest = fnv1a_u64(digest, caps[g * 2usize + 1usize] as u64)
                      g = g + 1usize
                    }
                    let ms: usize = caps[0] as usize
                    let me: usize = caps[1] as usize
                    cur = if me > ms { me } else { me + next_cp_byte_step(&lbuf[0..line_len_l], line_len_l, me, use_utf8_ll) }
                  }
                  if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
                } else if long_rc == 0i32 && file_mode == 3i32 {
                  let mut cur: usize = 0usize
                  let mut last_copy: usize = 0usize
                  let mut line_hit: i32 = 0i32
                  while cur <= line_len_l {
                    let hit: i32 = if use_utf8_ll {
                      regex_find_first_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 1i32, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, caps)
                    } else {
                      regex_find_first(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &lbuf[0..line_len_l], line_len_l, cur, 0i32, 1i32, c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps, stk_pc, stk_kind, stk_slot, stk_old, caps)
                    }
                    if hit == 0i32 { break }
                    line_hit = 1i32
                    match_cnt = match_cnt + 1u64
                    let ms: usize = caps[0] as usize
                    let me: usize = caps[1] as usize
                    digest = fnv1a_slice(digest, &lbuf[0..line_len_l], last_copy, ms)
                    out_bytes_cnt[0] = out_bytes_cnt[0] + ((ms - last_copy) as u64)
                    digest = expand_replacement_hash(repl_buf, repl_len, &lbuf[0..line_len_l], ng, caps, digest, out_bytes_cnt)
                    last_copy = me
                    if me > ms { cur = me } else {
                      if me < line_len_l {
                        let step: usize = next_cp_byte_step(&lbuf[0..line_len_l], line_len_l, me, use_utf8_ll)
                        digest = fnv1a_slice(digest, &lbuf[0..line_len_l], me, me + step)
                        out_bytes_cnt[0] = out_bytes_cnt[0] + (step as u64)
                        last_copy = me + step
                        cur = me + step
                      } else {
                        cur = me + 1usize
                      }
                    }
                  }
                  digest = fnv1a_slice(digest, &lbuf[0..line_len_l], last_copy, line_len_l)
                  out_bytes_cnt[0] = out_bytes_cnt[0] + ((line_len_l - last_copy) as u64)
                  if has_nl_l {
                    digest = fnv1a_byte(digest, 10u8)
                    out_bytes_cnt[0] = out_bytes_cnt[0] + 1u64
                  }
                  if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
                }
              }
            }
            if long_rc != 0i32 {
              let _cl_e2: i32 = close_fd(fd)
              if long_rc == 2i32 {
                write_err_s("ERR: line exceeds 64 MiB limit\n")
              } else if long_rc == 3i32 {
                write_err_s("ERR: invalid UTF-8 in input\n")
              } else {
                write_err_s("ERR: read error\n")
              }
              return 1i32
            }
            carry = next_carry
            continue
          } else if found_nl == 0i32 {
            // Partial read with no LF yet: keep accumulating into cbuf
            carry = buf_len
            continue
          }
        }

        let mut ls: usize = 0usize
        while ls < proc_end {
          let le: usize = find_byte_swar(cbuf, ls, proc_end, 10u8)
          let has_nl: bool = le < proc_end
          let line_len: usize = le - ls
          lno = lno + 1u64
          let line_is_ascii: bool = is_ascii_buf(&cbuf[ls..le], line_len)
          if !line_is_ascii && !validate_utf8(&cbuf[ls..le], line_len) {
            let _cl_u: i32 = close_fd(fd)
            write_err_s("ERR: invalid UTF-8 in input\n")
            return 1i32
          }
          let use_utf8_ln: bool = !pat_is_ascii || !line_is_ascii

          if file_mode == 4i32 {
            // grep-c mode: count matching lines identically to `grep -E -c`
            let hit: i32 = if use_utf8_ln {
              nfa_find_span_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &cbuf[ls..le], line_len, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
            } else if use_ds_lit {
              match_lit_dotstar_lit(&cbuf[ls..le], line_len, ds_lit_a, ds_la, ds_lit_b, ds_lb)
            } else if use_onepass != 0i32 {
              onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, 0usize, 2usize, caps)
            } else {
              nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
            }
            if hit != 0i32 {
              line_cnt = line_cnt + 1u64
            }
          } else if file_mode == 1i32 {
            let hit: i32 = if use_utf8_ln {
              let h0: i32 = nfa_find_span_utf8(op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf, &cbuf[ls..le], line_len, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
              if h0 != 0i32 { caps[0] = spn[0]; caps[1] = spn[1] }
              h0
            } else if use_onepass != 0i32 {
              onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, 0usize, num_slots, caps)
            } else {
              let h0: i32 = nfa_find_span(op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, 0usize, 0i32, 0i32, c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn)
              if h0 != 0i32 { caps[0] = spn[0]; caps[1] = spn[1] }
              h0
            }
            if hit != 0i32 {
              line_cnt = line_cnt + 1u64
              match_cnt = match_cnt + 1u64
              digest = fnv1a_u64(digest, lno)
              digest = fnv1a_u64(digest, caps[0] as u64)
              digest = fnv1a_u64(digest, caps[1] as u64)
              if limit_n > 0u64 && printed < limit_n {
                op_pos = flush_if_near_full(out_buf, op_pos, line_len + 32usize)
                op_pos = b_push_u64(out_buf, op_pos, lno)
                op_pos = b_push(out_buf, op_pos, 58u8)
                op_pos = b_push_slice(out_buf, op_pos, cbuf, ls, le)
                op_pos = b_push(out_buf, op_pos, 10u8)
                printed = printed + 1u64
              }
            }
          } else if file_mode == 0i32 {
            let mut cur: usize = 0usize
            let mut line_hit: i32 = 0i32
            if use_utf8_ln {
              while cur <= line_len {
                let hit: i32 = nfa_find_span_utf8(
                  op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
                  &cbuf[ls..le], line_len, cur, 0i32, 0i32,
                  c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                digest = fnv1a_u64(digest, spn[0] as u64)
                digest = fnv1a_u64(digest, spn[1] as u64)
                let ms: usize = spn[0] as usize
                let me: usize = spn[1] as usize
                cur = if me > ms { me } else { me + next_cp_byte_step(&cbuf[ls..le], line_len, me, true) }
              }
            } else if use_onepass != 0i32 {
              while cur <= line_len {
                let hit: i32 = onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, cur, 2usize, caps)
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                digest = fnv1a_u64(digest, caps[0] as u64)
                digest = fnv1a_u64(digest, caps[1] as u64)
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                cur = if me > ms { me } else { me + 1usize }
              }
            } else {
              while cur <= line_len {
                let hit: i32 = nfa_find_span(
                  op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
                  &cbuf[ls..le], line_len, cur, 0i32, 0i32,
                  c_pc, c_st, n_pc, n_st, vis, gen_box, stk_pc, spn
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                digest = fnv1a_u64(digest, spn[0] as u64)
                digest = fnv1a_u64(digest, spn[1] as u64)
                let ms: usize = spn[0] as usize
                let me: usize = spn[1] as usize
                cur = if me > ms { me } else { me + 1usize }
              }
            }
            if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
          } else if file_mode == 2i32 {
            let mut cur: usize = 0usize
            let mut line_hit: i32 = 0i32
            if use_utf8_ln {
              while cur <= line_len {
                let hit: i32 = regex_find_first_utf8(
                  op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
                  &cbuf[ls..le], line_len, cur, 0i32, 1i32,
                  c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
                  stk_pc, stk_kind, stk_slot, stk_old, caps
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                let mut g: usize = 0usize
                while g <= ng {
                  digest = fnv1a_u64(digest, caps[g * 2usize] as u64)
                  digest = fnv1a_u64(digest, caps[g * 2usize + 1usize] as u64)
                  g = g + 1usize
                }
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                cur = if me > ms { me } else { me + next_cp_byte_step(&cbuf[ls..le], line_len, me, true) }
              }
            } else if use_onepass != 0i32 {
              while cur <= line_len {
                let hit: i32 = onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, cur, num_slots, caps)
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                let mut g: usize = 0usize
                while g <= ng {
                  digest = fnv1a_u64(digest, caps[g * 2usize] as u64)
                  digest = fnv1a_u64(digest, caps[g * 2usize + 1usize] as u64)
                  g = g + 1usize
                }
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                cur = if me > ms { me } else { me + 1usize }
              }
            } else {
              while cur <= line_len {
                let hit: i32 = regex_find_first(
                  op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
                  &cbuf[ls..le], line_len, cur, 0i32, 1i32,
                  c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
                  stk_pc, stk_kind, stk_slot, stk_old, caps
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                digest = fnv1a_u64(digest, lno)
                let mut g: usize = 0usize
                while g <= ng {
                  digest = fnv1a_u64(digest, caps[g * 2usize] as u64)
                  digest = fnv1a_u64(digest, caps[g * 2usize + 1usize] as u64)
                  g = g + 1usize
                }
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                cur = if me > ms { me } else { me + 1usize }
              }
            }
            if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
          } else if file_mode == 3i32 {
            let mut cur: usize = 0usize
            let mut last_copy: usize = 0usize
            let mut line_hit: i32 = 0i32
            if use_utf8_ln {
              while cur <= line_len {
                let hit: i32 = regex_find_first_utf8(
                  op, arg1, arg2, class_bits, ucls_meta, ucls_ranges, pf,
                  &cbuf[ls..le], line_len, cur, 0i32, 1i32,
                  c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
                  stk_pc, stk_kind, stk_slot, stk_old, caps
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                digest = fnv1a_slice(digest, &cbuf[ls..le], last_copy, ms)
                out_bytes_cnt[0] = out_bytes_cnt[0] + ((ms - last_copy) as u64)
                digest = expand_replacement_hash(repl_buf, repl_len, &cbuf[ls..le], ng, caps, digest, out_bytes_cnt)
                last_copy = me
                if me > ms {
                  cur = me
                } else {
                  if me < line_len {
                    let step: usize = next_cp_byte_step(&cbuf[ls..le], line_len, me, true)
                    digest = fnv1a_slice(digest, &cbuf[ls..le], me, me + step)
                    out_bytes_cnt[0] = out_bytes_cnt[0] + (step as u64)
                    last_copy = me + step
                    cur = me + step
                  } else {
                    cur = me + 1usize
                  }
                }
              }
            } else if use_onepass != 0i32 {
              while cur <= line_len {
                let hit: i32 = onepass_find_first(op1_k, op1_a, op1_b, op1_t, op1_masks, class_bits, pf, start_bits, prefix_bytes, &cbuf[ls..le], line_len, cur, num_slots, caps)
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                digest = fnv1a_slice(digest, &cbuf[ls..le], last_copy, ms)
                out_bytes_cnt[0] = out_bytes_cnt[0] + ((ms - last_copy) as u64)
                digest = expand_replacement_hash(repl_buf, repl_len, &cbuf[ls..le], ng, caps, digest, out_bytes_cnt)
                last_copy = me
                if me > ms {
                  cur = me
                } else {
                  if me < line_len {
                    digest = fnv1a_byte(digest, cbuf[ls + me])
                    out_bytes_cnt[0] = out_bytes_cnt[0] + 1u64
                    last_copy = me + 1usize
                  }
                  cur = me + 1usize
                }
              }
            } else {
              while cur <= line_len {
                let hit: i32 = regex_find_first(
                  op, arg1, arg2, class_bits, pf, start_bits, prefix_bytes,
                  &cbuf[ls..le], line_len, cur, 0i32, 1i32,
                  c_pc, c_st, n_pc, n_st, c_caps, n_caps, vis, gen_box, work_caps,
                  stk_pc, stk_kind, stk_slot, stk_old, caps
                )
                if hit == 0i32 { break }
                line_hit = 1i32
                match_cnt = match_cnt + 1u64
                let ms: usize = caps[0] as usize
                let me: usize = caps[1] as usize
                digest = fnv1a_slice(digest, &cbuf[ls..le], last_copy, ms)
                out_bytes_cnt[0] = out_bytes_cnt[0] + ((ms - last_copy) as u64)
                digest = expand_replacement_hash(repl_buf, repl_len, &cbuf[ls..le], ng, caps, digest, out_bytes_cnt)
                last_copy = me
                if me > ms {
                  cur = me
                } else {
                  if me < line_len {
                    digest = fnv1a_byte(digest, cbuf[ls + me])
                    out_bytes_cnt[0] = out_bytes_cnt[0] + 1u64
                    last_copy = me + 1usize
                  }
                  cur = me + 1usize
                }
              }
            }
            digest = fnv1a_slice(digest, &cbuf[ls..le], last_copy, line_len)
            out_bytes_cnt[0] = out_bytes_cnt[0] + ((line_len - last_copy) as u64)
            if has_nl {
              digest = fnv1a_byte(digest, 10u8)
              out_bytes_cnt[0] = out_bytes_cnt[0] + 1u64
            }
            if line_hit != 0i32 { line_cnt = line_cnt + 1u64 }
          }

          if has_nl { ls = le + 1usize } else { break }
        }

        // Shift partial trailing line to front of cbuf
        let leftover: usize = buf_len - proc_end
        let mut ci: usize = 0usize
        while ci < leftover {
          cbuf[ci] = cbuf[proc_end + ci]
          ci = ci + 1usize
        }
        carry = leftover
      }
      let _cl: i32 = close_fd(fd)
      if op_pos > 0usize {
        let _fl0 = flush_stdout(out_buf, op_pos)
      }
      fsz = total_bytes_read as usize
    }

    let t_end: u64 = now_ns()
    if file_mode == 4i32 {
      let mut pg: usize = b_push_u64(out_buf, 0usize, line_cnt)
      pg = b_push(out_buf, pg, 10u8)
      let _fl = flush_stdout(out_buf, pg)
      return if line_cnt > 0u64 { 0i32 } else { 1i32 }
    }
    let mut p: usize = 0usize
    p = b_c_purple(out_buf, p, color_on)
    p = b_push_str(out_buf, p, "bytes=")
    p = b_push_u64(out_buf, p, total_bytes_read)
    p = b_push_str(out_buf, p, " lines=")
    p = b_push_u64(out_buf, p, line_cnt)
    p = b_push_str(out_buf, p, " matches=")
    p = b_push_u64(out_buf, p, match_cnt)
    p = b_push_str(out_buf, p, " digest=")
    p = b_push_hex64(out_buf, p, digest)
    if file_mode == 3i32 {
      p = b_push_str(out_buf, p, " out_bytes=")
      p = b_push_u64(out_buf, p, out_bytes_cnt[0])
    }
    p = b_push_str(out_buf, p, " time_ms=")
    p = b_push_ms3(out_buf, p, t_end - t_start)
    p = b_ansi_reset(out_buf, p, color_on)
    p = b_push(out_buf, p, 10u8)
    let _fl = flush_stdout(out_buf, p)
    return 0i32
  }
}
