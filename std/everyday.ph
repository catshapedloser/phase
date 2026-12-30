// std/everyday.ph: Pure safe Phase general-purpose everyday transforms.
use std::bytes::{is_space, is_alnum, lower_byte, upper_byte, in_str, eq_lit, find_str};
use std::text::{slice_copy, next_line, next_word, trim_bytes, hex_digit_val};
use std::fs::{file_size_bytes_slice, write_file_bytes};
use std::str::parse_int;
use std::collections::{StrBuf, sb_new, sb_push, sb_push_bytes, sb_push_str, sb_pop, sb_last, sb_bytes, StrList, sl_new, sl_push, sl_get, VecI64, vi_new, vi_push, StrMapI64, sm_new, sm_add, sm_sort_freq};

pub fn split_lines(s: &[u8]) -> StrList {
  let mut out = sl_new()
  let mut at: usize = 0
  while at < s.len {
    let l = next_line(s, &mut at)
    sl_push(&mut out, l.as_flat())
  }
  out
}

// Whether `part` stands in `s` right at `at`.
pub fn __phase_std_text_at(s: &[u8], part: &[u8], at: usize) -> bool {
  if at > s.len || part.len > s.len - at { return false }
  for i in 0..part.len {
    if s[at + i] != part[i] { return false }
  }
  true
}

// Where `part` first stands in `s`, looking from `from`, or -1.
pub fn __phase_std_text_find(s: &[u8], part: &[u8], from: usize) -> i64 {
  let mut at = from
  while at <= s.len && part.len <= s.len - at {
    if __phase_std_text_at(s, part, at) { return at as i64 }
    at += 1
  }
  -1
}

// The stretches between each `sep`, empty ones too, as Python's `split(sep)` gives them.
pub fn __phase_std_text_split(s: &[u8], sep: &[u8]) -> StrList {
  if sep.len == 0 { __phase_std_stop("split and replace need some text to look for") }
  let mut out = sl_new()
  let mut start: usize = 0
  let mut hit = __phase_std_text_find(s, sep, 0)
  while hit >= 0 {
    let end = hit as usize
    sl_push(&mut out, &s[start..end])
    start = end + sep.len
    hit = __phase_std_text_find(s, sep, start)
  }
  sl_push(&mut out, &s[start..s.len])
  out
}

pub fn split_words(s: &[u8]) -> StrList {
  let mut out = sl_new()
  let mut at: usize = 0
  while at < s.len {
    let w = next_word(s, &mut at)
    if w.len > 0 {
      sl_push(&mut out, w.as_flat())
    }
  }
  out
}

pub fn split_fields(s: &[u8], sep: char) -> StrList {
  let mut out = sl_new()
  if s.len == 0 {
    return out
  }
  let mut at: usize = 0
  while at <= s.len {
    let start = at
    let mut p = start
    while p < s.len && s[p] != sep {
      p += 1
    }
    let part = slice_copy(s, start, p)
    sl_push(&mut out, part.as_flat())
    if p >= s.len {
      break
    }
    at = p + 1
  }
  out
}

pub fn parse_ints(s: &[u8]) -> VecI64 {
  let mut out = vi_new()
  let mut at: usize = 0
  while at < s.len {
    let w = next_word(s, &mut at)
    if w.len > 0 {
      vi_push(&mut out, parse_int(w.as_flat()))
    }
  }
  out
}

pub fn to_lower(s: &[u8]) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len](0)
  for i in 0..s.len {
    out[i] = lower_byte(s[i])
  }
  out
}

pub fn to_upper(s: &[u8]) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len](0)
  for i in 0..s.len {
    out[i] = upper_byte(s[i])
  }
  out
}

pub fn to_alnum_lower(s: &[u8]) -> tensor<u8>[0] {
  let mut b = sb_new()
  for i in 0..s.len {
    if is_alnum(s[i]) {
      sb_push(&mut b, lower_byte(s[i]))
    }
  }
  sb_bytes(&b)
}

pub fn extract_alnum_words(s: &[u8]) -> StrList {
  let mut out = sl_new()
  let mut b = sb_new()
  for i in 0..s.len {
    if is_alnum(s[i]) {
      sb_push(&mut b, lower_byte(s[i]))
    } else if b.n > 0 {
      let w = sb_bytes(&b)
      sl_push(&mut out, w.as_flat())
      b.n = 0
    }
  }
  if b.n > 0 {
    let w = sb_bytes(&b)
    sl_push(&mut out, w.as_flat())
  }
  out
}

pub fn reverse_bytes(s: &[u8]) -> tensor<u8>[0] {
  let m = s.len
  let mut out = tensor<u8>[m](0)
  for i in 0..m {
    out[i] = s[m - 1 - i]
  }
  out
}

pub fn sort_bytes(s: &[u8]) -> tensor<u8>[0] {
  let m = s.len
  let mut out = tensor<u8>[m](0)
  for i in 0..m {
    out[i] = s[i]
  }
  let mut i: usize = 1
  while i < m {
    let key = out[i]
    let mut j = i
    while j > 0 && out[j - 1] > key {
      out[j] = out[j - 1]
      j -= 1
    }
    out[j] = key
    i += 1
  }
  out
}

pub fn format_hex(s: &[u8]) -> tensor<u8>[0] {
  let mut b = sb_new()
  let digits = "0123456789abcdef"
  for i in 0..s.len {
    if i > 0 {
      sb_push(&mut b, ' ' as u8)
    }
    let v = s[i] as usize
    sb_push(&mut b, str_byte(digits, v / 16))
    sb_push(&mut b, str_byte(digits, v % 16))
  }
  sb_bytes(&b)
}

pub fn ascii_preview(s: &[u8]) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len](0)
  for i in 0..s.len {
    let b = s[i]
    out[i] = if b >= ' ' && b <= '~' { b } else { '.' as u8 }
  }
  out
}

pub fn format_base(n_in: i64, base: i64) -> tensor<u8>[0] {
  let digits = "0123456789ABCDEF"
  if n_in == 0 {
    let mut z = tensor<u8>[1](0)
    z[0] = '0' as u8
    return z
  }
  let mut n = n_in
  let mut neg = false
  if n < 0 {
    neg = true
    n = -n
  }
  let mut tmp = tensor<u8>[64](0)
  let mut k: usize = 0
  while n > 0 && k < 64 {
    tmp[k] = str_byte(digits, (n % base) as usize)
    n = n / base
    k += 1
  }
  let mut b = sb_new()
  if neg {
    sb_push(&mut b, '-' as u8)
  }
  while k > 0 {
    k -= 1
    sb_push(&mut b, tmp[k])
  }
  sb_bytes(&b)
}

pub fn count_freqs(xs: &StrList) -> StrMapI64 {
  let mut m = sm_new()
  for i in 0..xs.n {
    let item = sl_get(xs, i)
    let _ = sm_add(&mut m, item.as_flat(), 1)
  }
  sm_sort_freq(&mut m)
  m
}

pub fn count_words(s: &[u8]) -> usize {
  let mut words: usize = 0
  let mut in_w = false
  for i in 0..s.len {
    if is_space(s[i]) {
      in_w = false
    } else if !in_w {
      in_w = true
      words += 1
    }
  }
  words
}

pub fn count_char(s: &[u8], target: char) -> usize {
  let mut cnt: usize = 0
  for i in 0..s.len {
    if s[i] == target {
      cnt += 1
    }
  }
  cnt
}

pub fn repeat_char(ch: char, n: usize) -> tensor<u8>[0] {
  tensor<u8>[n](ch as u8)
}

pub fn first_field(s: &[u8], sep: char) -> tensor<u8>[0] {
  let mut p: usize = 0
  while p < s.len && s[p] != sep {
    p += 1
  }
  slice_copy(s, 0, p)
}

pub fn filter_bytes_in(s: &[u8], allowed: str) -> tensor<u8>[0] {
  let mut b = sb_new()
  for i in 0..s.len {
    if in_str(s[i], allowed) {
      sb_push(&mut b, s[i])
    }
  }
  sb_bytes(&b)
}

pub fn cli_args() -> StrList {
  let mut out = sl_new()
  let argc = cli_arg_count()
  let mut i: usize = 1
  while i < argc {
    let mut cap: usize = 4096
    let mut buf = tensor<u8>[cap](0)
    let mut got = cli_arg_bytes(i, buf.as_flat_mut())
    while got >= 0 && (got as usize) >= cap && cap < 1048576 {
      cap = cap * 2
      buf = tensor<u8>[cap](0)
      got = cli_arg_bytes(i, buf.as_flat_mut())
    }
    if got >= 0 {
      let n = got as usize
      let f = buf.as_flat()
      let m = if n <= f.len { n } else { f.len }
      sl_push(&mut out, &f[0..m])
    }
    i += 1
  }
  out
}

pub fn flag_str(xs: &StrList, name: str, fallback: str) -> tensor<u8>[0] {
  let mut found = false
  let mut val = tensor<u8>[0](0)
  let mut i: usize = 0
  while i < xs.n {
    let cur = sl_get(xs, i)
    if eq_lit(cur.as_flat(), name) && i + 1 < xs.n {
      val = sl_get(xs, i + 1)
      found = true
      i += 2
    } else {
      i += 1
    }
  }
  if found {
    return val
  }
  let mut b = sb_new()
  sb_push_str(&mut b, fallback)
  sb_bytes(&b)
}

pub fn flag_int(xs: &StrList, name: str, fallback: i64) -> i64 {
  let mut val = fallback
  let mut i: usize = 0
  while i < xs.n {
    let cur = sl_get(xs, i)
    if eq_lit(cur.as_flat(), name) && i + 1 < xs.n {
      let raw = sl_get(xs, i + 1)
      val = parse_int(raw.as_flat())
      i += 2
    } else {
      i += 1
    }
  }
  val
}

pub fn flag_bool(xs: &StrList, name: str) -> bool {
  for i in 0..xs.n {
    let cur = sl_get(xs, i)
    if eq_lit(cur.as_flat(), name) {
      return true
    }
  }
  false
}

pub fn parse_nums(s: &[u8]) -> tensor<i64>[0] {
  let v = parse_ints(s)
  let mut out = tensor<i64>[v.n](0)
  let d = v.data.as_flat()
  for i in 0..v.n {
    out[i] = d[i]
  }
  out
}

pub fn split_nums_bytes(s: &[u8], sep: char) -> tensor<i64>[0] {
  let parts = split_fields(s, sep)
  let mut out = tensor<i64>[parts.n](0)
  for i in 0..parts.n {
    let p = sl_get(&parts, i)
    out[i] = parse_int(p.as_flat())
  }
  out
}

pub fn str_or_default(s: &[u8], fallback: str) -> tensor<u8>[0] {
  if s.len > 0 {
    return slice_copy(s, 0, s.len)
  }
  let mut b = sb_new()
  sb_push_str(&mut b, fallback)
  sb_bytes(&b)
}

pub fn hex_encode(s: &[u8]) -> tensor<u8>[0] {
  let digits = "0123456789abcdef"
  let mut out = tensor<u8>[s.len * 2](0)
  for i in 0..s.len {
    let v = s[i] as usize
    out[i * 2] = str_byte(digits, v / 16)
    out[i * 2 + 1] = str_byte(digits, v % 16)
  }
  out
}

pub fn try_hex_decode(s: &[u8], out: &mut StrBuf) -> bool {
  let mut have_hi = false
  let mut hi: i64 = 0
  for i in 0..s.len {
    let b = s[i]
    if is_space(b) {
      continue
    }
    let v = hex_digit_val(b)
    if v < 0 {
      return false
    }
    if !have_hi {
      hi = v
      have_hi = true
    } else {
      sb_push(out, (hi * 16 + v) as u8)
      have_hi = false
    }
  }
  !have_hi
}

pub fn hex_decode(s: &[u8]) -> tensor<u8>[0] {
  let mut b = sb_new()
  let _ = try_hex_decode(s, &mut b)
  sb_bytes(&b)
}

pub fn base64_encode(s: &[u8]) -> tensor<u8>[0] {
  let tbl = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
  let n = s.len
  if n == 0 {
    return tensor<u8>[0](0)
  }
  let out_len = ((n + 2) / 3) * 4
  let mut out = tensor<u8>[out_len](0)
  let mut i: usize = 0
  let mut o: usize = 0
  while i < n {
    let b0 = s[i] as usize
    let b1 = if i + 1 < n { s[i + 1] as usize } else { 0 }
    let b2 = if i + 2 < n { s[i + 2] as usize } else { 0 }
    let v = (b0 << 16) | (b1 << 8) | b2
    out[o] = str_byte(tbl, (v >> 18) & 63)
    out[o + 1] = str_byte(tbl, (v >> 12) & 63)
    out[o + 2] = if i + 1 < n { str_byte(tbl, (v >> 6) & 63) } else { '=' as u8 }
    out[o + 3] = if i + 2 < n { str_byte(tbl, v & 63) } else { '=' as u8 }
    i += 3
    o += 4
  }
  out
}

// `__phase_std_stop` is the built-in `stop`. The library uses this name so that a program may have
// a function of its own called `stop`.

/// Shows the question, waits for a typed line and gives it back without the line end.
/// Stops the program when there is nothing left to read, so a loop can't ask forever.
pub fn ask(question: str) -> tensor<u8>[0] {
  let _ = write_stdout_bytes(question.as_bytes())
  let _ = stdout_flush()
  let mut line = sb_new()
  if !__phase_std_line(&mut line) { __phase_std_stop("\nnobody answered: {question}") }
  sb_bytes(&line)
}

/// The next typed line without its line end, or an empty text when there is nothing left to read.
pub fn read_line() -> tensor<u8>[0] {
  let mut line = sb_new()
  let _ = __phase_std_line(&mut line)
  sb_bytes(&line)
}

// Reads one line into `line`. False when the input was already at its end.
fn __phase_std_line(line: &mut StrBuf) -> bool {
  let mut b = stdin_read_byte()
  if b < 0 { return false }
  while b >= 0 && b != 10 {
    sb_push(line, b as u8)
    b = stdin_read_byte()
  }
  if sb_last(line) == 13 { let _ = sb_pop(line) }
  true
}

/// Everything in a file. Stops the program if the file can't be opened.
pub fn read_file(name: &[u8]) -> tensor<u8>[0] {
  let size = file_size_bytes_slice(name)
  if size < 0 { __phase_std_stop("can't open {name} (is it there? try file_exists first)") }
  let mut room = tensor<u8>[max(size, 1) as usize](0)
  let got = read_bytes(bytes_to_str(name, name.len()), room.as_flat_mut())
  if got != size { __phase_std_stop("can't read {name}") }
  slice_copy(room.as_flat(), 0, size as usize)
}

/// Puts text in a file, replacing what was there. Stops the program if it can't be saved.
pub fn save_file(name: &[u8], text: &[u8]) {
  if write_file_bytes(name, text) != text.len() as i64 { __phase_std_stop("can't save {name}") }
}

/// The lines of a file, as a list.
pub fn read_lines(name: &[u8]) -> StrList {
  let all = read_file(name)
  split_lines(all.as_flat())
}

/// Puts a list in a file, one line each.
pub fn save_lines(name: &[u8], xs: &StrList) {
  let mut out = sb_new()
  for i in 0..xs.n {
    let item = sl_get(xs, i)
    sb_push_bytes(&mut out, item.as_flat())
    sb_push(&mut out, 10)
  }
  save_file(name, &sb_bytes(&out))
}

/// Takes one thing off a list. The ones after it move up. The compiler knows this one from a
/// `remove` of the program's own by its `__from`, and picks `take_off` for lists of other things.
pub fn remove(__from: &mut StrList, at: usize) { __phase_std_take_off(__from, at) }

pub fn __phase_std_take_off(xs: &mut StrList, at: usize) {
  if at >= xs.n { __phase_std_stop("can't remove number {at}, the list has {xs.n}") }
  let mut kept = sl_new()
  for i in 0..xs.n {
    if i != at {
      let item = sl_get(xs, i)
      sl_push(&mut kept, item.as_flat())
    }
  }
  *xs = kept
}

pub fn split_once_bytes(s: &[u8], sep: str) -> StrList {
  let mut out = sl_new()
  let pos = find_str(s, sep)
  if pos < 0 {
    sl_push(&mut out, s)
    return out
  }
  let p = pos as usize
  let head = slice_copy(s, 0, p)
  sl_push(&mut out, head.as_flat())
  let after = p + sep.len
  let tail = if after <= s.len { slice_copy(s, after, s.len) } else { tensor<u8>[0](0) }
  sl_push(&mut out, tail.as_flat())
  out
}

/// A text of its own, for a program that has a `format` of its own.
pub fn __phase_std_own(s: &[u8]) -> tensor<u8>[0] { slice_copy(s, 0, s.len) }
