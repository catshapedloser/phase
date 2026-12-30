// std/text.ph: Pure safe Phase everyday text scanning, slicing, and parsing.
use std::case_data::{__phase_std_case_up, __phase_std_case_up_multi, __phase_std_case_down, __phase_std_case_down_multi, __phase_std_case_flags};
use std::io::{read_all_stdin, __phase_std_io_stdin};
use std::bytes::{is_space, is_digit, is_alpha, is_alnum, is_lower, is_upper, lower_byte, upper_byte, bytes_eq, cmp_bytes, eq_lit, starts_with_lit, ends_with_lit, last_dot};
use std::str::{parse_int, parse_int_base, parse_float};

pub fn slice_copy(s: &[u8], lo: usize, hi: usize) -> tensor<u8>[0] {
  __phase_std_text_slice(s, lo, hi)
}

fn __phase_std_text_slice(s: &[u8], lo: usize, hi: usize) -> tensor<u8>[0] {
  let end = if hi > s.len { s.len } else { hi }
  let start = if lo > end { end } else { lo }
  let n = end - start
  let mut out = tensor<u8>[n](0)
  for i in 0..n {
    out[i] = s[start + i]
  }
  out
}

pub fn trim_bytes(s: &[u8]) -> tensor<u8>[0] {
  let mut lo: usize = 0
  let mut hi: usize = s.len
  while lo < hi && is_space(s[lo]) {
    lo += 1
  }
  while hi > lo && is_space(s[hi - 1]) {
    hi -= 1
  }
  slice_copy(s, lo, hi)
}

pub fn trim(s: &[u8]) -> tensor<u8>[0] {
  trim_bytes(s)
}

pub fn trim_end_bytes(s: &[u8]) -> tensor<u8>[0] {
  let mut hi: usize = s.len
  while hi > 0 && (s[hi - 1] == '\r' || s[hi - 1] == '\n') {
    hi -= 1
  }
  slice_copy(s, 0, hi)
}

pub fn skip_ws(s: &[u8], start: usize) -> usize {
  let mut i = if start > s.len { s.len } else { start }
  while i < s.len && is_space(s[i]) {
    i += 1
  }
  i
}

pub fn end_of(s: &[u8], start: usize, sep: u8) -> usize {
  let mut i = if start > s.len { s.len } else { start }
  while i < s.len && s[i] != sep {
    i += 1
  }
  i
}

pub fn next_line(s: &[u8], at: &mut usize) -> tensor<u8>[0] {
  let start = *at
  let n = s.len
  let mut p = start
  while p < n && s[p] != '\n' {
    p += 1
  }
  let mut end = p
  if end > start && s[end - 1] == '\r' {
    end -= 1
  }
  if p < n {
    *at = p + 1
  } else {
    *at = n
  }
  slice_copy(s, start, end)
}

pub fn next_word(s: &[u8], at: &mut usize) -> tensor<u8>[0] {
  let n = s.len
  let mut p = *at
  while p < n && is_space(s[p]) {
    p += 1
  }
  let start = p
  while p < n && !is_space(s[p]) {
    p += 1
  }
  *at = p
  slice_copy(s, start, p)
}

pub fn next_field(s: &[u8], at: &mut usize, sep: u8) -> tensor<u8>[0] {
  let start = *at
  let n = s.len
  let mut p = start
  while p < n && s[p] != sep {
    p += 1
  }
  let end = p
  if p < n {
    *at = p + 1
  } else {
    *at = n
  }
  slice_copy(s, start, end)
}

pub fn hex_digit_val(b: u8) -> i64 {
  if b >= '0' && b <= '9' {
    return (b - ('0' as u8)) as i64
  }
  if b >= 'a' && b <= 'f' {
    return 10 + (b - ('a' as u8)) as i64
  }
  if b >= 'A' && b <= 'F' {
    return 10 + (b - ('A' as u8)) as i64
  }
  -1
}

pub fn parse_hex4(s: &[u8], at: usize) -> i64 {
  if at > s.len || s.len - at < 4 {
    return -1
  }
  let d0 = hex_digit_val(s[at])
  let d1 = hex_digit_val(s[at + 1])
  let d2 = hex_digit_val(s[at + 2])
  let d3 = hex_digit_val(s[at + 3])
  if d0 < 0 || d1 < 0 || d2 < 0 || d3 < 0 {
    return -1
  }
  d0 * 4096 + d1 * 256 + d2 * 16 + d3
}

fn __phase_std_text_size(cp: i64) -> usize {
  if cp < 0 || cp > 0x10ffff || (cp >= 0xd800 && cp <= 0xdfff) { return 0 }
  if cp < 128 { return 1 }
  if cp < 2048 { return 2 }
  if cp < 65536 { return 3 }
  4
}

// The caller has checked the scalar and reserved exactly n bytes.
fn __phase_std_text_encode(out: &mut [u8], pos: usize, cp: i64, n: usize) {
  if n == 1 { out[pos] = cp as u8; return }
  let mut v = cp
  let mut i = n
  while i > 1 {
    i -= 1
    out[pos + i] = (128 + v % 64) as u8
    v = v / 64
  }
  let first: i64 = if n == 2 { 192 } else { if n == 3 { 224 } else { 240 } }
  out[pos] = (first + v) as u8
}

pub fn utf8_encode_cp(cp: i64) -> tensor<u8>[0] {
  let n = __phase_std_text_size(cp)
  let mut out = tensor<u8>[n](0)
  if n > 0 { __phase_std_text_encode(out.as_flat_mut(), 0, cp, n) }
  out
}

// UTF-8 scalar access. These work on bytes, including embedded NUL.
// Return -1 at end or at a malformed sequence. Advance only on success.
// In a loop, at == s.len means clean EOF. A smaller offset locates the error.
pub fn utf8_next(s: &[u8], at: &mut usize) -> i64 {
  __phase_std_text_next(s, at)
}

fn __phase_std_text_next(s: &[u8], at: &mut usize) -> i64 {
  let i = *at
  if i >= s.len { return -1 }
  let lead = s[i]
  if lead < 128 {
    *at = i + 1
    return lead as i64
  }
  if lead < 194 || lead > 244 { return -1 }
  let size: usize = if lead < 224 { 2 } else { if lead < 240 { 3 } else { 4 } }
  if size > s.len - i { return -1 }
  let second = s[i + 1]
  if second < 128 || second > 191 { return -1 }
  // Shortest form, no surrogate values, no scalar above U+10FFFF.
  if (lead == 224 && second < 160) || (lead == 237 && second >= 160) { return -1 }
  if (lead == 240 && second < 144) || (lead == 244 && second >= 144) { return -1 }
  let prefix: i64 = if size == 2 { 192 } else { if size == 3 { 224 } else { 240 } }
  let mut cp = ((lead as i64) - prefix) * 64 + (second as i64) - 128
  for j in 2..size {
    let tail = s[i + j]
    if tail < 128 || tail > 191 { return -1 }
    cp = cp * 64 + (tail as i64) - 128
  }
  *at = i + size
  cp
}

// Count scalar values, not bytes, grapheme clusters or display cells.
pub fn utf8_len(s: &[u8]) -> i64 {
  let mut i: usize = 0
  let mut n: i64 = 0
  while i < s.len {
    if __phase_std_text_next(s, &mut i) < 0 { return -1 }
    n += 1
  }
  n
}

pub fn utf8_count(s: &[u8], cp: i64) -> i64 {
  if cp < 0 || cp > 1114111 || (cp >= 55296 && cp <= 57343) { return -1 }
  let mut i: usize = 0
  let mut n: i64 = 0
  while i < s.len {
    let c = __phase_std_text_next(s, &mut i)
    if c < 0 { return -1 }
    if c == cp { n += 1 }
  }
  n
}

// Reverse scalar order while retaining each scalar's original byte sequence.
// Malformed input produces no bytes. Use utf8_len for an explicit error check.
pub fn utf8_reverse(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_text_reverse(s)
}

fn __phase_std_text_reverse(s: &[u8]) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len](0)
  let mut i: usize = 0
  while i < s.len {
    let start = i
    if __phase_std_text_next(s, &mut i) < 0 { return tensor<u8>[0](0) }
    let pos = s.len - i
    for k in 0..(i - start) { out[pos + k] = s[start + k] }
  }
  out
}

// Keep one input buffer. The index gives scalar lengths and byte ranges
// without allocating a new string for every record examined.
pub struct TextLines {
  pub data: tensor<u8>[0],
  pub starts: tensor<usize>[0],
  pub ends: tensor<usize>[0],
  pub width: tensor<i64>[0],
  pub n: usize,
  pub valid: bool,
}

// LF delimits a record. Strip trailing CRs as in rstrip("\r\n").
// A final LF adds no extra record. Any malformed UTF-8 rejects the whole input.
pub fn index_lines(data: tensor<u8>[0]) -> TextLines {
  __phase_std_text_index(data)
}

fn __phase_std_text_index(data: tensor<u8>[0]) -> TextLines {
  let s = data.as_flat()
  let mut n: usize = 0
  for j in 0..s.len {
    if s[j] == '\n' { n += 1 }
  }
  if s.len > 0 && s[s.len - 1] != '\n' { n += 1 }
  let mut starts = tensor<usize>[n](0)
  let mut ends = tensor<usize>[n](0)
  let mut width = tensor<i64>[n](0)
  let mut i: usize = 0
  for row in 0..n {
    let start = i
    let mut len: i64 = 0
    while i < s.len && s[i] != '\n' {
      if __phase_std_text_next(s, &mut i) < 0 {
        return TextLines(data, starts, ends, width, 0, false)
      }
      len += 1
    }
    let mut end = i
    while end > start && s[end - 1] == '\r' {
      end -= 1
      len -= 1
    }
    starts[row] = start
    ends[row] = end
    width[row] = len
    if i < s.len { i += 1 }
  }
  TextLines(data, starts, ends, width, n, true)
}

pub fn text_lines() -> TextLines {
  __phase_std_text_index(__phase_std_io_stdin())
}

pub fn line(rows: &TextLines, i: usize) -> tensor<u8>[0] {
  if i >= rows.n { return tensor<u8>[0](0) }
  __phase_std_text_slice(rows.data.as_flat(), rows.starts[i], rows.ends[i])
}

// Unicode 18.0 White_Space. ASCII information separators are not part of it.
fn __phase_std_text_space(c: i64) -> bool {
  if c <= 127 { return c == 32 || (c >= 9 && c <= 13) }
  c == 0x85 || c == 0xa0 || c == 0x1680 || (c >= 0x2000 && c <= 0x200a) ||
    c == 0x2028 || c == 0x2029 || c == 0x202f || c == 0x205f || c == 0x3000
}

// Each Nd block starts at a zero and contains ten contiguous scalars.
// Six hex columns per zero, from UnicodeData.txt 18.0.0. See UNICODE-LICENSE.txt.
// phase-awk -F';' '$7=="0"{printf "%s",substr("000000"$1,length($1)+1)}' UnicodeData.txt
fn __phase_std_text_decimal(c: i64) -> i64 {
  if c < 128 { return if c >= 48 && c <= 57 { c - 48 } else { -1 } }
  let bases = "0000300006600006F00007C00009660009E6000A66000AE6000B66000BE6000C66000CE6000D66000DE6000E50000ED0000F200010400010900017E00018100019460019D0001A80001A90001B50001BB0001C40001C5000A62000A8D000A90000A9D000A9F000AA5000ABF000FF100104A0010D30010D400110660110F00111360111D00112F00114500114D00116500116C00116D00116DA0117300118E0011950011BF0011C50011D50011DA0011DE0011F50016130016A60016AC0016B50016D7001CCF001D7CE01D7D801D7E201D7EC01D7F601E14001E2F001E4F001E5F101E95001FBF0"
  let mut lo: usize = 0
  let mut hi = bases.len / 6
  while lo < hi {
    let mid = lo + (hi - lo) / 2
    let mut zero: i64 = 0
    for i in 0..6 {
      let h = str_byte(bases, mid * 6 + i) as i64
      let d = if h <= 57 { h - 48 } else { h - 55 }
      zero = zero * 16 + d
    }
    if c < zero { hi = mid }
    else if c >= zero + 10 { lo = mid + 1 }
    else { return c - zero }
  }
  -1
}

// For comparisons against bounded sizes. Accept a signed decimal, single
// underscores between digits, and surrounding Unicode whitespace. Saturate
// outside i64, still checking every trailing byte. On failure leave value alone.
// Keep using try_int for checked ASCII fields that must reject overflow.
pub fn try_saturating_int(s: &[u8], value: &mut i64) -> bool {
  let mut at: usize = 0
  let mut c = __phase_std_text_next(s, &mut at)
  while __phase_std_text_space(c) { c = __phase_std_text_next(s, &mut at) }
  let neg = c == 45
  if neg || c == 43 { c = __phase_std_text_next(s, &mut at) }
  let bound = if neg { 0x8000000000000000u64 } else { 0x7fffffffffffffffu64 }
  let mut mag = 0u64
  let mut have_digit = false
  while c >= 0 {
    if c == 95 && have_digit {
      have_digit = false
    } else {
      let digit = __phase_std_text_decimal(c)
      if digit < 0 { break }
      let d = digit as u64
      if mag > (bound - d) / 10u64 { mag = bound }
      else { mag = mag * 10u64 + d }
      have_digit = true
    }
    c = __phase_std_text_next(s, &mut at)
  }
  while __phase_std_text_space(c) { c = __phase_std_text_next(s, &mut at) }
  if !have_digit || c >= 0 || at != s.len { return false }
  *value = if neg && mag > 0u64 { -((mag - 1u64) as i64) - 1 } else { mag as i64 }
  true
}

// Unicode 18 default full casing. Read the fixed-width records produced
// by scripts/unicode_tables.ph. Index and mappings are immutable literals.
fn __phase_std_case_read(packed: str, at: usize, n: usize) -> i64 {
  let mut v: i64 = 0
  for i in 0..n {
    let b = str_byte(packed, at + i) as i64
    let unit = if b == 112 { 44 } else { b - 48 }
    v = v * 64 + unit
  }
  v
}

// First record whose input is greater than cp, returned as a byte offset.
fn __phase_std_case_limit(t: str, cp: i64, record: usize, key: usize) -> usize {
  let mut lo: usize = 0
  let mut hi = t.len / record
  while lo < hi {
    let mid = lo + (hi - lo) / 2
    let first = __phase_std_case_read(t, mid * record, key)
    if first > cp { hi = mid } else { lo = mid + 1 }
  }
  lo * record
}

fn __phase_std_case_map(t: str, multi: str, cp: i64) -> i64 {
  if cp >= 262144 { return cp }
  let end = __phase_std_case_limit(t, cp, 7, 3)
  if end == 0 { return cp }
  let pos = end - 7
  let delta = cp - __phase_std_case_read(t, pos, 3)
  let tag = __phase_std_case_read(t, pos + 3, 1)
  if tag < 62 {
    let stride: i64 = if tag < 31 { 1 } else { 2 }
    if delta > (tag % 31) * stride || delta % stride != 0 { return cp }
    return __phase_std_case_read(t, pos + 4, 3) + delta
  }
  if delta != 0 { return cp }
  let at = __phase_std_case_read(t, pos + 4, 3) as usize
  let mut value = __phase_std_case_read(multi, at, 3) + __phase_std_case_read(multi, at + 3, 3) * 262144
  if tag == 63 { value += __phase_std_case_read(multi, at + 6, 3) * 68719476736 }
  value
}

fn __phase_std_case_property(t: str, cp: i64) -> i64 {
  let end = __phase_std_case_limit(t, cp, 6, 4)
  if end == 0 { return 0 }
  let diff = cp - __phase_std_case_read(t, end - 6, 4)
  let run = __phase_std_case_read(t, end - 2, 2)
  if diff > run % 2048 { return 0 }
  1 + run / 2048
}

// Only inspect neighboring runs for Greek capital sigma. A sigma itself
// stops the search, so each ignorable run is visited at most twice per pass.
fn __phase_std_case_cased(s: &[u8], start: usize, back: bool, flags: str) -> bool {
  let mut i = start
  while true {
    if back {
      if i == 0 { return false }
      i -= 1
      while i > 0 && s[i] >= 128 && s[i] < 192 { i -= 1 }
    }
    let mut next = i
    let cp = __phase_std_text_next(s, &mut next)
    if cp < 0 { return false }
    let prop = __phase_std_case_property(flags, cp)
    if prop != 2 { return prop == 1 }
    if !back { i = next }
  }
  false
}

// First measure the exact output and validate the input. Then write into
// one allocation. Copy unchanged scalars directly, including U+40000..10FFFF.
fn __phase_std_case_pass(s: &[u8], upper: bool, t: str, multi: str, flags: str, out: &mut [u8]) -> usize {
  let mut i: usize = 0
  let mut n: usize = 0
  while i < s.len {
    if s[i] < 128 {
      let mut ch = s[i]
      if upper {
        if ch >= 'a' && ch <= 'z' { ch -= 32 }
      } else if ch >= 'A' && ch <= 'Z' { ch += 32 }
      if out.len > 0 { out[n] = ch }
      n += 1
      i += 1
      continue
    }
    let start = i
    let cp = __phase_std_text_next(s, &mut i)
    if cp < 0 { return 0 }
    let mut mapped = __phase_std_case_map(t, multi, cp)
    if !upper && cp == 0x3a3 && __phase_std_case_cased(s, start, true, flags) &&
       !__phase_std_case_cased(s, i, false, flags) {
      mapped = 0x3c2
    }
    if mapped == cp {
      if out.len > 0 {
        for k in 0..(i - start) { out[n + k] = s[start + k] }
      }
      n += i - start
    } else {
      while mapped != 0 {
        let v = mapped % 262144
        let size = __phase_std_text_size(v)
        if out.len > 0 { __phase_std_text_encode(out, n, v, size) }
        n += size
        mapped = mapped / 262144
      }
    }
  }
  n
}

fn __phase_std_case_convert(s: &[u8], up: bool, t: str, multi: str, flags: str) -> tensor<u8>[0] {
  let mut empty = tensor<u8>[0](0)
  let n = __phase_std_case_pass(s, up, t, multi, flags, empty.as_flat_mut())
  if n == 0 { return empty }
  let mut out = tensor<u8>[n](0)
  let written = __phase_std_case_pass(s, up, t, multi, flags, out.as_flat_mut())
  if written != n { return empty }
  out
}

fn __phase_std_text_upper(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_case_convert(s, true, __phase_std_case_up(), __phase_std_case_up_multi(), "")
}

fn __phase_std_text_lower(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_case_convert(s, false, __phase_std_case_down(), __phase_std_case_down_multi(), __phase_std_case_flags())
}

// Remove all occurrences of one scalar. Validate first, so a late bad
// byte cannot yield a partial transformed string.
pub fn without(s: &[u8], ch: char) -> tensor<u8>[0] {
  let target = ch as i64
  let mut keep = s.len
  let mut i: usize = 0
  while i < s.len {
    let start = i
    let cp = __phase_std_text_next(s, &mut i)
    if cp < 0 { return tensor<u8>[0](0) }
    if cp == target { keep -= i - start }
  }
  let mut out = tensor<u8>[keep](0)
  i = 0
  let mut pos: usize = 0
  while i < s.len {
    let start = i
    let cp = __phase_std_text_next(s, &mut i)
    if cp != target {
      for j in start..i { out[pos] = s[j]; pos += 1 }
    }
  }
  out
}

// Trim leading ASCII whitespace (matches Python str.lstrip for ASCII ws).
pub fn trim_start_bytes(s: &[u8]) -> tensor<u8>[0] {
  let lo = skip_ws(s, 0)
  slice_copy(s, lo, s.len)
}

// Remove prefix if present (matches Python str.removeprefix).
pub fn strip_prefix_bytes(s: &[u8], pre: &[u8]) -> tensor<u8>[0] {
  if pre.len == 0 { return slice_copy(s, 0, s.len) }
  if s.len >= pre.len && bytes_eq(s[0..pre.len], pre) {
    return slice_copy(s, pre.len, s.len)
  }
  slice_copy(s, 0, s.len)
}

// Count non-overlapping matches of pat in s (matches Python str.count).
// For empty pat, counts UTF-8 codepoint boundaries (utf8_len + 1).
pub fn count_matches(s: &[u8], pat: &[u8]) -> i64 {
  if pat.len == 0 {
    return utf8_len(s) + 1
  }
  let mut tot: i64 = 0
  let mut i: usize = 0
  let p0 = pat[0]
  while i + pat.len <= s.len {
    if s[i] == p0 && bytes_eq(s[i..(i + pat.len)], pat) {
      tot += 1
      i += pat.len
    } else {
      i += 1
    }
  }
  tot
}

// Replace all non-overlapping occurrences of old with rep (matches Python str.replace).
// When old is empty, inserts rep at every UTF-8 codepoint boundary.
pub fn replace_all(s: &[u8], old: &[u8], rep: &[u8]) -> tensor<u8>[0] {
  if old.len == 0 {
    let mut n_cp: usize = 0
    let mut i: usize = 0
    while i < s.len {
      let mut j = i
      let cp = __phase_std_text_next(s, &mut j)
      if cp < 0 { i += 1 } else { i = j }
      n_cp += 1
    }
    let out_len = s.len + (n_cp + 1) * rep.len
    let mut out = tensor<u8>[out_len](0)
    let mut pos: usize = 0
    for k in 0..rep.len { out[pos] = rep[k]; pos += 1 }
    i = 0
    while i < s.len {
      let mut j = i
      let cp = __phase_std_text_next(s, &mut j)
      let step_end = if cp < 0 { i + 1 } else { j }
      for b in i..step_end { out[pos] = s[b]; pos += 1 }
      for k in 0..rep.len { out[pos] = rep[k]; pos += 1 }
      i = step_end
    }
    return out
  }
  let mut hits: usize = 0
  let mut i: usize = 0
  let o0 = old[0]
  while i + old.len <= s.len {
    if s[i] == o0 && bytes_eq(s[i..(i + old.len)], old) {
      hits += 1
      i += old.len
    } else {
      i += 1
    }
  }
  if hits == 0 { return slice_copy(s, 0, s.len) }
  let out_len = s.len - hits * old.len + hits * rep.len
  let mut out = tensor<u8>[out_len](0)
  let mut pos: usize = 0
  i = 0
  while i < s.len {
    if i + old.len <= s.len && s[i] == o0 && bytes_eq(s[i..(i + old.len)], old) {
      for k in 0..rep.len { out[pos] = rep[k]; pos += 1 }
      i += old.len
    } else {
      out[pos] = s[i]
      pos += 1
      i += 1
    }
  }
  out
}

// Expand ASCII tab characters to spaces (matches Python str.expandtabs).
// Tracks column in UTF-8 codepoints (continuation bytes 0x80..0xBF don't advance col).
pub fn expandtabs(s: &[u8], tabsize: usize) -> tensor<u8>[0] {
  let mut out_len: usize = 0
  let mut col: usize = 0
  for i in 0..s.len {
    let c = s[i]
    if c == b'\t' {
      if tabsize > 0 {
        let sp = tabsize - (col % tabsize)
        out_len += sp
        col += sp
      }
    } else if c == b'\n' || c == b'\r' {
      out_len += 1
      col = 0
    } else {
      out_len += 1
      if (c & 0xC0) != 0x80 { col += 1 }
    }
  }
  let mut out = tensor<u8>[out_len](0)
  let mut pos: usize = 0
  col = 0
  for i in 0..s.len {
    let c = s[i]
    if c == b'\t' {
      if tabsize > 0 {
        let sp = tabsize - (col % tabsize)
        for k in 0..sp { out[pos] = b' '; pos += 1 }
        col += sp
      }
    } else if c == b'\n' || c == b'\r' {
      out[pos] = c
      pos += 1
      col = 0
    } else {
      out[pos] = c
      pos += 1
      if (c & 0xC0) != 0x80 { col += 1 }
    }
  }
  out
}

// Pad string on the left with ASCII '0' to reach width codepoints (matches Python str.zfill).
// Preserves a single leading '+' or '-' before the padding zeros.
pub fn zfill(s: &[u8], width: usize) -> tensor<u8>[0] {
  let mut cp_len: usize = 0
  for i in 0..s.len {
    if (s[i] & 0xC0) != 0x80 { cp_len += 1 }
  }
  if cp_len >= width { return slice_copy(s, 0, s.len) }
  let pad = width - cp_len
  let mut out = tensor<u8>[s.len + pad](0)
  let mut pos: usize = 0
  let mut start: usize = 0
  if s.len > 0 && (s[0] == b'-' || s[0] == b'+') {
    out[pos] = s[0]
    pos += 1
    start = 1
  }
  for k in 0..pad {
    out[pos] = b'0'
    pos += 1
  }
  for i in start..s.len {
    out[pos] = s[i]
    pos += 1
  }
  out
}

// Keep only ASCII digit bytes '0'..'9'.
pub fn keep_digits(s: &[u8]) -> tensor<u8>[0] {
  let mut n: usize = 0
  for i in 0..s.len {
    if is_digit(s[i]) { n += 1 }
  }
  let mut out = tensor<u8>[n](0)
  let mut pos: usize = 0
  for i in 0..s.len {
    let c = s[i]
    if is_digit(c) {
      out[pos] = c
      pos += 1
    }
  }
  out
}

// Collapse runs of ASCII whitespace into single spaces (matches " ".join(s.split())).
pub fn collapse_spaces(s: &[u8]) -> tensor<u8>[0] {
  let mut out_len: usize = 0
  let mut i: usize = 0
  let mut words: usize = 0
  while i < s.len {
    while i < s.len && is_space(s[i]) { i += 1 }
    if i >= s.len { break }
    let start = i
    while i < s.len && !is_space(s[i]) { i += 1 }
    if words > 0 { out_len += 1 }
    out_len += i - start
    words += 1
  }
  if words == 0 { return tensor<u8>[0](0) }
  let mut out = tensor<u8>[out_len](0)
  let mut pos: usize = 0
  let mut first = true
  i = 0
  while i < s.len {
    while i < s.len && is_space(s[i]) { i += 1 }
    if i >= s.len { break }
    let start = i
    while i < s.len && !is_space(s[i]) { i += 1 }
    if !first { out[pos] = b' '; pos += 1 }
    first = false
    for k in start..i { out[pos] = s[k]; pos += 1 }
  }
  out
}

// Reverse whitespace-separated words joined by single spaces (matches " ".join(reversed(s.split()))).
pub fn reverse_words(s: &[u8]) -> tensor<u8>[0] {
  let mut n_words: usize = 0
  let mut total_bytes: usize = 0
  let mut i: usize = 0
  while i < s.len {
    while i < s.len && is_space(s[i]) { i += 1 }
    if i >= s.len { break }
    let start = i
    while i < s.len && !is_space(s[i]) { i += 1 }
    total_bytes += i - start
    n_words += 1
  }
  if n_words == 0 { return tensor<u8>[0](0) }
  let out_len = total_bytes + (n_words - 1)
  let mut out = tensor<u8>[out_len](0)
  let mut pos: usize = 0
  let mut j: usize = s.len
  let mut first = true
  while j > 0 {
    while j > 0 && is_space(s[j - 1]) { j -= 1 }
    if j == 0 { break }
    let end = j
    while j > 0 && !is_space(s[j - 1]) { j -= 1 }
    if !first { out[pos] = b' '; pos += 1 }
    first = false
    for k in j..end { out[pos] = s[k]; pos += 1 }
  }
  out
}

// Trim trailing ASCII whitespace (matches Python str.rstrip for ASCII ws).
pub fn trim_end_ws(s: &[u8]) -> tensor<u8>[0] {
  let mut hi: usize = s.len
  while hi > 0 && is_space(s[hi - 1]) { hi -= 1 }
  slice_copy(s, 0, hi)
}

// Remove suffix if present (matches Python str.removesuffix).
pub fn strip_suffix_bytes(s: &[u8], suf: &[u8]) -> tensor<u8>[0] {
  if suf.len == 0 || suf.len > s.len { return slice_copy(s, 0, s.len) }
  let cut = s.len - suf.len
  if bytes_eq(s[cut..s.len], suf) { return slice_copy(s, 0, cut) }
  slice_copy(s, 0, s.len)
}

// Pad string on the right with fill byte to reach width codepoints (matches Python str.ljust).
pub fn pad_right(s: &[u8], width: usize, fill: u8) -> tensor<u8>[0] {
  let mut cp_len: usize = 0
  for i in 0..s.len {
    if (s[i] & 0xC0) != 0x80 { cp_len += 1 }
  }
  if cp_len >= width { return slice_copy(s, 0, s.len) }
  let pad = width - cp_len
  let mut out = tensor<u8>[s.len + pad](fill)
  for i in 0..s.len { out[i] = s[i] }
  out
}

// Text after the last occurrence of sep byte, or all of s if absent (matches s.split(sep)[-1]).
pub fn after_last(s: &[u8], sep: u8) -> tensor<u8>[0] {
  let mut lo: usize = s.len
  while lo > 0 && s[lo - 1] != sep { lo -= 1 }
  slice_copy(s, lo, s.len)
}

// First Unicode scalar value in s, or -1 if empty or malformed UTF-8.
pub fn utf8_first_cp(s: &[u8]) -> i64 {
  let mut at: usize = 0
  __phase_std_text_next(s, &mut at)
}

// True if s is valid UTF-8 and reads the same forward and backward by scalar value.
pub fn is_palindrome(s: &[u8]) -> bool {
  if utf8_len(s) < 0 { return false }
  let r = __phase_std_text_reverse(s)
  bytes_eq(s, r.as_flat())
}

// Inherent methods on TextLines (keeps malformed-UTF-8 checks explicit via rows.valid).
pub fn TextLines__line(rows: &TextLines, i: usize) -> tensor<u8>[0] {
  line(rows, i)
}

pub fn TextLines__is_sorted(rows: &TextLines) -> bool {
  let data = rows.data.as_flat()
  for i in 1..rows.n {
    let a = &data[rows.starts[i - 1]..rows.ends[i - 1]]
    let b = &data[rows.starts[i]..rows.ends[i]]
    if cmp_bytes(a, b) > 0 { return false }
  }
  true
}

pub fn TextLines__longest(rows: &TextLines) -> usize {
  let mut best: usize = 0
  for i in 1..rows.n {
    if rows.width[i] > rows.width[best] { best = i }
  }
  best
}

pub fn TextLines__count_cp(rows: &TextLines, from: usize, cp: i64) -> i64 {
  let data = rows.data.as_flat()
  let mut n: i64 = 0
  for i in from..rows.n {
    n += utf8_count(&data[rows.starts[i]..rows.ends[i]], cp)
  }
  n
}
