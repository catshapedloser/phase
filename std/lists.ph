// std/lists.ph: the same everyday words for every list, whatever it holds.
//
//   xs.sum() min() max() mean() median() first() last() count(x) has(x)
//   xs.sorted() reversed() map(|x| ..) filter(|x| ..) any(|x| ..) all(|x| ..) from(i) join(", ")
//
// They work on a plain `[3, 1, 2]`, on what `vec()` and `fvec()` make, and on `tensor<i64>`.
// Lists of text have the ones that make sense for text. Text itself has map, filter, any and all,
// a letter at a time. An empty list has no first, last, min, max, mean or median, so those stop the
// program and say so. A sum too big for i64 stops too. A list is never changed in place.
use std::bytes::{bytes_eq, cmp_bytes};
use std::math::{add_checked};
use std::text::{slice_copy, trim_bytes};
use std::str::{try_int, try_float, format_fixed, parse_fixed};
use std::collections::{StrBuf, sb_new, sb_push, sb_push_bytes, sb_bytes, StrList, sl_new, sl_push, sl_push_str, sl_get, sl_contains, VecI64, vi_new, vi_push, __phase_std_vi_sort, VecF64, vf_new, vf_push, vf_get, StrMapI64, sm_new, sm_set, sm_key, sm_val, StrMapF64, fm_new, fm_set, StrSet, StrGroups, Grid, grid_new, grid_get, grid_set, sort_names_list, sort_up_f64, count_up};
use std::everyday::{count_freqs, split_words, __phase_std_text_find};

pub fn __phase_std_need(n: usize, word: &[u8]) {
  if n == 0 { __phase_std_stop("{word}() needs a list with something in it") }
}

// Whole numbers

pub fn Ints__sum(xs: &[i64]) -> i64 {
  let mut total = 0
  for x in xs {
    if !add_checked(&mut total, x) { __phase_std_stop("sum() is too big for a whole number") }
  }
  total
}
pub fn Ints__min(xs: &[i64]) -> i64 {
  __phase_std_need(xs.len, "min")
  let mut best = xs[0]
  for x in xs { if x < best { best = x } }
  best
}
pub fn Ints__max(xs: &[i64]) -> i64 {
  __phase_std_need(xs.len, "max")
  let mut best = xs[0]
  for x in xs { if x > best { best = x } }
  best
}
pub fn Ints__mean(xs: &[i64]) -> f64 {
  __phase_std_need(xs.len, "mean")
  Ints__sum(xs) as f64 / xs.len as f64
}
pub fn Ints__sorted(xs: &[i64]) -> tensor<i64>[0] {
  let mut out = tensor<i64>[xs.len](0)
  for i in 0..xs.len { out[i] = xs[i] }
  __phase_std_vi_sort(out.as_flat_mut())
  out
}
pub fn Ints__median(xs: &[i64]) -> f64 {
  __phase_std_need(xs.len, "median")
  let up = Ints__sorted(xs)
  up[(xs.len - 1) / 2] as f64 / 2.0 + up[xs.len / 2] as f64 / 2.0
}
pub fn Ints__reversed(xs: &[i64]) -> tensor<i64>[0] {
  let mut out = tensor<i64>[xs.len](0)
  for i in 0..xs.len { out[i] = xs[xs.len - 1 - i] }
  out
}
pub fn Ints__first(xs: &[i64]) -> i64 {
  __phase_std_need(xs.len, "first")
  xs[0]
}
pub fn Ints__last(xs: &[i64]) -> i64 {
  __phase_std_need(xs.len, "last")
  xs[xs.len - 1]
}
pub fn Ints__count(xs: &[i64], want: i64) -> i64 {
  let mut n = 0
  for x in xs { if x == want { n += 1 } }
  n
}
pub fn Ints__has(xs: &[i64], want: i64) -> bool { Ints__count(xs, want) > 0 }
pub fn Ints__map(xs: &[i64], f: fn(i64) -> i64) -> tensor<i64>[0] {
  let mut out = tensor<i64>[xs.len](0)
  for i in 0..xs.len { out[i] = f(xs[i]) }
  out
}
pub fn Ints__filter(xs: &[i64], f: fn(i64) -> bool) -> tensor<i64>[0] {
  let mut kept = vi_new()
  for x in xs { if f(x) { vi_push(&mut kept, x) } }
  let mut out = tensor<i64>[kept.n](0)
  for i in 0..kept.n { out[i] = kept.data[i] }
  out
}
pub fn Ints__any(xs: &[i64], f: fn(i64) -> bool) -> bool {
  for x in xs { if f(x) { return true } }
  false
}
pub fn Ints__all(xs: &[i64], f: fn(i64) -> bool) -> bool {
  for x in xs { if !f(x) { return false } }
  true
}

pub fn VecI64__sum(v: &VecI64) -> i64 { Ints__sum(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__min(v: &VecI64) -> i64 { Ints__min(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__max(v: &VecI64) -> i64 { Ints__max(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__mean(v: &VecI64) -> f64 { Ints__mean(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__median(v: &VecI64) -> f64 { Ints__median(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__first(v: &VecI64) -> i64 { Ints__first(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__last(v: &VecI64) -> i64 { Ints__last(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__count(v: &VecI64, want: i64) -> i64 { Ints__count(&v.data.as_flat()[0..v.n], want) }
pub fn VecI64__has(v: &VecI64, want: i64) -> bool { Ints__has(&v.data.as_flat()[0..v.n], want) }
pub fn VecI64__sorted(v: &VecI64) -> tensor<i64>[0] { Ints__sorted(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__reversed(v: &VecI64) -> tensor<i64>[0] { Ints__reversed(&v.data.as_flat()[0..v.n]) }
pub fn VecI64__map(v: &VecI64, f: fn(i64) -> i64) -> tensor<i64>[0] { Ints__map(&v.data.as_flat()[0..v.n], f) }
pub fn VecI64__filter(v: &VecI64, f: fn(i64) -> bool) -> tensor<i64>[0] { Ints__filter(&v.data.as_flat()[0..v.n], f) }
pub fn VecI64__any(v: &VecI64, f: fn(i64) -> bool) -> bool { Ints__any(&v.data.as_flat()[0..v.n], f) }
pub fn VecI64__all(v: &VecI64, f: fn(i64) -> bool) -> bool { Ints__all(&v.data.as_flat()[0..v.n], f) }

// Numbers with a point

pub fn Floats__sum(xs: &[f64]) -> f64 {
  let mut total = 0.0
  for x in xs { total += x }
  total
}
pub fn Floats__min(xs: &[f64]) -> f64 {
  __phase_std_need(xs.len, "min")
  let mut best = xs[0]
  for x in xs { if x < best { best = x } }
  best
}
pub fn Floats__max(xs: &[f64]) -> f64 {
  __phase_std_need(xs.len, "max")
  let mut best = xs[0]
  for x in xs { if x > best { best = x } }
  best
}
pub fn Floats__mean(xs: &[f64]) -> f64 {
  __phase_std_need(xs.len, "mean")
  Floats__sum(xs) / xs.len as f64
}
pub fn Floats__last(xs: &[f64]) -> f64 {
  __phase_std_need(xs.len, "last")
  xs[xs.len - 1]
}
pub fn Floats__map(xs: &[f64], f: fn(f64) -> f64) -> tensor<f64>[0] {
  let mut out = tensor<f64>[xs.len](0.0)
  for i in 0..xs.len { out[i] = f(xs[i]) }
  out
}
pub fn Floats__sorted(xs: &[f64]) -> tensor<f64>[0] {
  let mut order = tensor<usize>[xs.len](0)
  count_up(order.as_flat_mut())
  sort_up_f64(order.as_flat_mut(), xs)
  let mut out = tensor<f64>[xs.len](0.0)
  for i in 0..xs.len { out[i] = xs[order[i]] }
  out
}
pub fn Floats__median(xs: &[f64]) -> f64 {
  __phase_std_need(xs.len, "median")
  let up = Floats__sorted(xs)
  (up[(xs.len - 1) / 2] + up[xs.len / 2]) / 2.0
}
pub fn VecF64__sum(v: &VecF64) -> f64 { Floats__sum(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__min(v: &VecF64) -> f64 { Floats__min(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__max(v: &VecF64) -> f64 { Floats__max(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__mean(v: &VecF64) -> f64 { Floats__mean(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__sorted(v: &VecF64) -> tensor<f64>[0] { Floats__sorted(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__median(v: &VecF64) -> f64 { Floats__median(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__last(v: &VecF64) -> f64 { Floats__last(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__map(v: &VecF64, f: fn(f64) -> f64) -> tensor<f64>[0] { Floats__map(&v.data.as_flat()[0..v.n], f) }

// Yes and no: `[a > 1, b > 2].count(true)`

pub fn Bools__count(xs: &[bool], want: bool) -> i64 {
  let mut n = 0
  for x in xs { if x == want { n += 1 } }
  n
}

// Lists of text

pub fn StrList__last(xs: &StrList) -> tensor<u8>[0] {
  __phase_std_need(xs.n, "last")
  sl_get(xs, xs.n - 1)
}
pub fn StrList__first(xs: &StrList) -> tensor<u8>[0] {
  __phase_std_need(xs.n, "first")
  sl_get(xs, 0)
}
pub fn StrList__has(xs: &StrList, want: &[u8]) -> bool { sl_contains(xs, want) }
pub fn StrList__count(xs: &StrList, want: &[u8]) -> i64 {
  let mut n = 0
  for x in xs { if bytes_eq(x, want) { n += 1 } }
  n
}
pub fn StrList__map(xs: &StrList, f: fn(&[u8]) -> tensor<u8>[0]) -> StrList {
  let mut out = sl_new()
  for x in xs { sl_push(&mut out, f(x)) }
  out
}
pub fn StrList__filter(xs: &StrList, f: fn(&[u8]) -> bool) -> StrList {
  let mut out = sl_new()
  for x in xs { if f(x) { sl_push(&mut out, x) } }
  out
}
pub fn StrList__any(xs: &StrList, f: fn(&[u8]) -> bool) -> bool {
  for x in xs { if f(x) { return true } }
  false
}
pub fn StrList__all(xs: &StrList, f: fn(&[u8]) -> bool) -> bool {
  for x in xs { if !f(x) { return false } }
  true
}
pub fn StrList__trimmed(xs: &StrList) -> StrList {
  let mut out = sl_new()
  for x in xs { sl_push(&mut out, trim_bytes(x)) }
  out
}
pub fn StrList__set(xs: &mut StrList, at: usize, s: &[u8]) {
  if at >= xs.n { __phase_std_stop("can't change number {at}, the list has {xs.n}") }
  let mut out = sl_new()
  for i in 0..xs.n {
    if i == at { sl_push(&mut out, s) } else { sl_push(&mut out, sl_get(xs, i)) }
  }
  *xs = out
}
pub fn StrList__reversed(xs: &StrList) -> StrList {
  let mut out = sl_new()
  for i in 0..xs.n { sl_push(&mut out, sl_get(xs, xs.n - 1 - i)) }
  out
}
pub fn StrList__sorted(xs: &StrList) -> StrList {
  let mut order = tensor<usize>[xs.n](0)
  count_up(order.as_flat_mut())
  sort_names_list(order.as_flat_mut(), xs)
  let mut out = sl_new()
  for i in 0..xs.n { sl_push(&mut out, sl_get(xs, order[i])) }
  out
}

// What a list looks like when it is printed: [3, 1, 2]
pub fn Ints__shown(xs: &[i64]) -> tensor<u8>[0] {
  let mut out = sb_new()
  for i in 0..xs.len {
    if i > 0 { sb_push_bytes(&mut out, ", ") }
    sb_push_bytes(&mut out, format("{xs[i]}"))
  }
  format("[{sb_bytes(&out)}]")
}
pub fn Floats__shown(xs: &[f64]) -> tensor<u8>[0] {
  let mut out = sb_new()
  for i in 0..xs.len {
    if i > 0 { sb_push_bytes(&mut out, ", ") }
    sb_push_bytes(&mut out, format("{xs[i]}"))
  }
  format("[{sb_bytes(&out)}]")
}
pub fn StrList__shown(xs: &StrList) -> tensor<u8>[0] {
  let mut out = sb_new()
  for i in 0..xs.n {
    if i > 0 { sb_push_bytes(&mut out, ", ") }
    sb_push_bytes(&mut out, "\"")
    sb_push_bytes(&mut out, sl_get(xs, i))
    sb_push_bytes(&mut out, "\"")
  }
  format("[{sb_bytes(&out)}]")
}
pub fn Strs__shown(xs: &[str]) -> tensor<u8>[0] { StrList__shown(&Strs__list(xs)) }
pub fn VecI64__shown(v: &VecI64) -> tensor<u8>[0] { Ints__shown(&v.data.as_flat()[0..v.n]) }
pub fn VecF64__shown(v: &VecF64) -> tensor<u8>[0] { Floats__shown(&v.data.as_flat()[0..v.n]) }

// The order things go in when sorted by a key: `order[0]` is the place of the smallest key.
// Things with the same key stay in the order they were in.
fn __phase_std_merge_order(n: usize, after: fn(usize, usize) -> bool) -> tensor<usize>[0] {
  let mut from = tensor<usize>[n](0)
  let mut into = tensor<usize>[n](0)
  for i in 0..n { from[i] = i }
  let mut width: usize = 1
  while width < n {
    let mut lo: usize = 0
    while lo < n {
      let mid = if width < n - lo { lo + width } else { n }
      let hi = if width < n - mid { mid + width } else { n }
      let mut a = lo
      let mut b = mid
      for k in lo..hi {
        if a < mid && (b >= hi || !after(from[a], from[b])) {
          into[k] = from[a]
          a += 1
        } else {
          into[k] = from[b]
          b += 1
        }
      }
      lo = hi
    }
    for i in 0..n { from[i] = into[i] }
    width = width * 2
  }
  from
}
pub fn Ints__order(keys: &[i64]) -> tensor<usize>[0] { __phase_std_merge_order(keys.len, |a, b| keys[a] > keys[b]) }
pub fn Floats__order(keys: &[f64]) -> tensor<usize>[0] { __phase_std_merge_order(keys.len, |a, b| keys[a] > keys[b]) }
pub fn StrList__order(keys: &StrList) -> tensor<usize>[0] {
  let mut order = tensor<usize>[keys.n](0)
  count_up(order.as_flat_mut())
  sort_names_list(order.as_flat_mut(), keys)
  order
}
pub fn Ints__sorted_by(xs: &[i64], f: fn(i64) -> i64) -> tensor<i64>[0] {
  let keys = Ints__map(xs, f)
  let order = Ints__order(keys.as_flat())
  let mut out = tensor<i64>[xs.len](0)
  for i in 0..xs.len { out[i] = xs[order[i]] }
  out
}
pub fn VecI64__sorted_by(v: &VecI64, f: fn(i64) -> i64) -> tensor<i64>[0] { Ints__sorted_by(&v.data.as_flat()[0..v.n], f) }

// A plain list of texts, `["tea", "jam"]`

pub fn Strs__list(xs: &[str]) -> StrList {
  let mut out = sl_new()
  for x in xs { sl_push_str(&mut out, x) }
  out
}
pub fn Strs__counts(xs: &[str]) -> StrMapI64 {
  let all = Strs__list(xs)
  count_freqs(&all)
}
pub fn Strs__has(xs: &[str], want: &[u8]) -> bool {
  let all = Strs__list(xs)
  sl_contains(&all, want)
}
pub fn Strs__sorted(xs: &[str]) -> StrList {
  let all = Strs__list(xs)
  StrList__sorted(&all)
}
pub fn Strs__join(xs: &[str], sep: &[u8]) -> tensor<u8>[0] {
  let mut out = sb_new()
  for i in 0..xs.len {
    if i > 0 { sb_push_bytes(&mut out, sep) }
    sb_push_bytes(&mut out, xs[i])
  }
  sb_bytes(&out)
}

// Text, a letter at a time

pub fn Bytes__map(s: &[u8], f: fn(u8) -> u8) -> tensor<u8>[0] {
  let mut out = tensor<u8>[s.len](0)
  for i in 0..s.len { out[i] = f(s[i]) }
  out
}
pub fn Bytes__filter(s: &[u8], f: fn(u8) -> bool) -> tensor<u8>[0] {
  let mut out = sb_new()
  for c in s { if f(c) { sb_push(&mut out, c) } }
  sb_bytes(&out)
}
pub fn Bytes__any(s: &[u8], f: fn(u8) -> bool) -> bool {
  for c in s { if f(c) { return true } }
  false
}
pub fn Bytes__all(s: &[u8], f: fn(u8) -> bool) -> bool {
  for c in s { if !f(c) { return false } }
  true
}
pub fn Bytes__count(s: &[u8], part: &[u8]) -> i64 {
  if part.len == 0 { __phase_std_stop("count needs some text to look for") }
  let mut n = 0
  let mut at = __phase_std_text_find(s, part, 0)
  while at >= 0 {
    n += 1
    at = __phase_std_text_find(s, part, at as usize + part.len)
  }
  n
}
pub fn Bytes__repeat(s: &[u8], times: i64) -> tensor<u8>[0] {
  let mut out = sb_new()
  for i in 0..times { sb_push_bytes(&mut out, s) }
  sb_bytes(&out)
}
/// The text up to where `f` first says no: `"###x".take(|c| c == '#')` is `###`.
pub fn Bytes__take(s: &[u8], f: fn(u8) -> bool) -> tensor<u8>[0] {
  let mut n: usize = 0
  while n < s.len && f(s[n]) { n += 1 }
  slice_copy(s, 0, n)
}
/// The stretches of one letter in a row: `"aabccc".runs()` is `aa`, `b`, `ccc`.
pub fn Bytes__runs(s: &[u8]) -> StrList {
  let mut out = sl_new()
  let mut start: usize = 0
  for i in 1..=s.len {
    if i == s.len || s[i] != s[start] {
      if i > start && start < s.len { sl_push(&mut out, &s[start..i]) }
      start = i
    }
  }
  out
}
/// The text before the first `sep`, or all of it: `"add milk".before(" ")` is `add`.
pub fn Bytes__before(s: &[u8], sep: &[u8]) -> tensor<u8>[0] {
  let at = __phase_std_text_find(s, sep, 0)
  slice_copy(s, 0, if at < 0 { s.len } else { at as usize })
}
/// The text after the first `sep`, or none: `"add milk".after(" ")` is `milk`.
pub fn Bytes__after(s: &[u8], sep: &[u8]) -> tensor<u8>[0] {
  let at = __phase_std_text_find(s, sep, 0)
  slice_copy(s, if at < 0 { s.len } else { at as usize + sep.len }, s.len)
}

/// `"naïve".letters()` is n, a, ï, v, e: a list with one letter in each place.
pub fn Bytes__letters(s: &[u8]) -> StrList {
  let mut out = sl_new()
  let mut from = 0
  while from < s.len {
    let mut to = from + 1
    while to < s.len && (s[to] & 192) == 128 { to += 1 }
    sl_push(&mut out, &s[from..to])
    from = to
  }
  out
}

// Word maps, biggest number first. Ties go A to Z. The map you ask stays as it was.

pub fn StrMapI64__most_first(m: &StrMapI64) -> StrMapI64 {
  let mut out = sm_new()
  let mut order = tensor<usize>[m.keys.n](0)
  let mut at = order.as_flat_mut()
  count_up(at)
  sort_names_list(at, &m.keys)
  // `order` is A to Z already and this sort keeps ties as they are.
  let mut spare = tensor<usize>[m.keys.n](0)
  let mut width = 1
  while width < m.keys.n {
    let mut from = 0
    while from < m.keys.n {
      let mid = if from + width < m.keys.n { from + width } else { m.keys.n }
      let end = if mid + width < m.keys.n { mid + width } else { m.keys.n }
      let mut a = from
      let mut b = mid
      for i in from..end {
        if a < mid && (b >= end || sm_val(m, order[a]) >= sm_val(m, order[b])) {
          spare[i] = order[a]
          a += 1
        } else {
          spare[i] = order[b]
          b += 1
        }
      }
      from = end
    }
    for i in 0..m.keys.n { order[i] = spare[i] }
    width = width * 2
  }
  for i in 0..m.keys.n { sm_set(&mut out, sm_key(m, order[i]), sm_val(m, order[i])) }
  out
}
pub fn StrMapF64__most_first(m: &StrMapF64) -> StrMapF64 {
  let mut out = fm_new()
  let mut order = tensor<usize>[m.keys.n](0)
  let mut at = order.as_flat_mut()
  count_up(at)
  sort_names_list(at, &m.keys)
  // `order` is A to Z already and this sort keeps ties as they are.
  let mut spare = tensor<usize>[m.keys.n](0)
  let mut width = 1
  while width < m.keys.n {
    let mut from = 0
    while from < m.keys.n {
      let mid = if from + width < m.keys.n { from + width } else { m.keys.n }
      let end = if mid + width < m.keys.n { mid + width } else { m.keys.n }
      let mut a = from
      let mut b = mid
      for i in from..end {
        if a < mid && (b >= end || vf_get(&m.vals, order[a]) >= vf_get(&m.vals, order[b])) {
          spare[i] = order[a]
          a += 1
        } else {
          spare[i] = order[b]
          b += 1
        }
      }
      from = end
    }
    for i in 0..m.keys.n { order[i] = spare[i] }
    width = width * 2
  }
  for i in 0..m.keys.n { fm_set(&mut out, sl_get(&m.keys, order[i]), vf_get(&m.vals, order[i])) }
  out
}
pub fn StrSet__len(s: &StrSet) -> usize { s.items.n }
pub fn StrGroups__len(g: &StrGroups) -> usize { g.keys.n }
/// A map drawn in text, one row a line: 1 where the letter is `mark`, 0 everywhere else.
pub fn grid_of(rows: &StrList, mark: char) -> Grid {
  let mut wide: usize = 0
  for row in rows { wide = max(wide, row.len) }
  let mut g = grid_new(rows.n, wide)
  for (r, row) in rows { for i in 0..row.len { if row[i] == mark { grid_set(&mut g, r as usize, i, 1) } } }
  g
}
/// The grid as text again: `g.draw(".#")` has `.` for 0 and `#` for 1, one row a line.
pub fn Grid__draw(g: &Grid, letters: &[u8]) -> tensor<u8>[0] {
  let mut out = sb_new()
  for r in 0..g.rows {
    if r > 0 { sb_push(&mut out, 10) }
    for c in 0..g.cols { sb_push(&mut out, letters[grid_get(g, r, c) as usize]) }
  }
  sb_bytes(&out)
}
pub fn Grid__sum(g: &Grid) -> i64 { Ints__sum(g.data.as_flat()) }

// Text into numbers and back. A text that isn't a number stops the program: a silent 0 is a wrong
// answer nobody sees. `is_int` and `is_float` are there for a program that wants to ask first.

pub fn int(s: &[u8]) -> i64 {
  let mut v = 0
  if !try_int(s, &mut v) { __phase_std_stop("'{s}' is not a whole number") }
  v
}
pub fn float(s: &[u8]) -> f64 {
  let mut v = 0.0
  if !try_float(s, &mut v) { __phase_std_stop("'{s}' is not a number") }
  v
}
pub fn is_int(s: &[u8]) -> bool {
  let mut v = 0
  try_int(s, &mut v)
}
pub fn is_float(s: &[u8]) -> bool {
  let mut v = 0.0
  try_float(s, &mut v)
}
pub fn ints(s: &[u8]) -> VecI64 {
  let mut out = vi_new()
  for w in split_words(s) { vi_push(&mut out, int(w)) }
  out
}
/// Money and the like, kept exact: `"18.5".units(2)` is 1850, and `money(1850)` is `18.50` again.
/// `"2.675".units(2)` stops: half a cent dropped in silence is a wrong total later.
pub fn units(s: &[u8], places: usize) -> i64 {
  let mut place: usize = 0
  for c in s {
    if place > places && c >= '1' && c <= '9' { __phase_std_stop("'{s}' has more than {places} digits after the point") }
    if place > 0 || c == '.' { place += 1 }
  }
  let mut v = 0
  if !parse_fixed(s, places, &mut v) { __phase_std_stop("'{s}' is not an amount") }
  v
}
pub fn money(cents: i64) -> tensor<u8>[0] { format_fixed(cents, 2) }
