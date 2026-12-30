// std/prelude.ph: Zero-ceremony Tier-1 Phase auto-prelude.
// Opt out per file with `#![no_prelude]`. User definitions and explicit `use std::...`
// imports always shadow prelude items cleanly without collision.
use std::io::read_all_stdin;
use std::bytes::{hex_val, is_space, is_digit, is_alpha, is_alnum, is_lower, is_upper, lower_byte, upper_byte, bytes_eq, cmp_bytes, eq_lit, starts_with_lit, ends_with_lit, find_byte, find_byte_from, find_str, find_str_from, rfind_byte, last_dot, contains_byte, index_str, in_str, eq_buf};
use std::str::{parse_int, parse_int_base, parse_float, try_float, is_valid_float, parse_fixed, format_fixed, try_int};
use std::math::{round_to, is_finite, add_checked, clamp_i64};
use std::text::{slice_copy, trim_bytes, trim_end_bytes, trim_start_bytes, trim_end_ws, strip_prefix_bytes, strip_suffix_bytes, count_matches, replace_all, expandtabs, zfill, pad_right, keep_digits, collapse_spaces, reverse_words, after_last, utf8_first_cp, is_palindrome, TextLines, TextLines__line, TextLines__is_sorted, TextLines__longest, TextLines__count_cp, index_lines, text_lines, line, next_line, next_word, next_field, skip_ws, end_of, utf8_next, utf8_len, utf8_count, utf8_reverse, try_saturating_int, without};
use std::text::{__phase_std_text_upper, __phase_std_text_lower, __phase_std_text_reverse, __phase_std_text_next, __phase_std_text_size, __phase_std_text_encode};
use std::fs::{file_exists};
use std::collections::{StrBuf, sb_new, sb_push, sb_push_ch, sb_push_bytes, sb_push_str, sb_push_int, sb_pop, sb_last, sb_at, sb_clear, sb_bytes, VecI64, vi_new, vi_push, vi_pop, vi_get, vi_set, vi_sort, vi_sort_pairs, vi_join, arr_join_ints, cmp_ints, __phase_std_vi_sort, vi_sum, vi_bsearch, VecF64, vf_new, vf_push, vf_pop, vf_get, StrList, sl_new, sl_push, sl_push_str, sl_drop_last, sl_get, sl_index_of, sl_contains, sl_join, count_up, sort_up_f64, sort_names_list, StrMapF64, fm_new, fm_find, fm_get, fm_set, StrMapStr, tm_new, tm_find, tm_get, tm_set, tm_val, StrMapI64, sm_new, sm_find, sm_has, sm_get, sm_set, sm_add, sm_key, sm_val, sm_sort_freq, sm_sort_keys, StrSet, ss_new, ss_has, ss_add, ss_inter_len, ss_diff_len, StrGroups, sg_new, sg_add, sg_key, sg_joined, Grid, grid_new, grid_get, grid_set, grid_neighbors, JsonKV, json_parse, json_key, json_val, json_get, MinHeap, heap_new, heap_push, heap_pop, heap_len, DequeI64, dq_new, dq_push, dq_pop, dq_len, OrderedMapI64, omap_new, omap_has, omap_get, omap_set, omap_move_end, omap_pop_first, omap_len, Vec2I64, v2_new, v2_push, v2_row, sm_slice, ss_from_list, StrPairs, sl_pairs, PairsI64, pi_new, pi_push, pi_sort, pi_get, pi_slice, pi_from};
use std::everyday::{__phase_std_text_at, __phase_std_text_find, __phase_std_text_split, ask, read_line, read_file, save_file, read_lines, save_lines, __phase_std_own, __phase_std_take_off, remove, split_lines, split_words, split_fields, parse_ints, parse_nums, split_nums_bytes, str_or_default, to_lower, to_upper, to_alnum_lower, extract_alnum_words, reverse_bytes, sort_bytes, format_hex, ascii_preview, format_base, count_freqs, count_words, count_char, repeat_char, first_field, filter_bytes_in, cli_args, flag_str, flag_int, flag_bool, hex_encode, hex_decode, try_hex_decode, base64_encode, split_once_bytes};
use std::lists::{__phase_std_need, is_int, is_float, Ints__sum, Ints__min, Ints__max, Ints__mean, Ints__sorted, Ints__median, Ints__reversed, Ints__first, Ints__last, Ints__count, Ints__has, Ints__map, Ints__filter, Ints__any, Ints__all, Ints__shown, Floats__shown, StrList__shown, Strs__shown, VecI64__shown, VecF64__shown, Ints__order, Floats__order, StrList__order, Ints__sorted_by, VecI64__sorted_by, VecI64__sum, VecI64__min, VecI64__max, VecI64__mean, VecI64__median, VecI64__first, VecI64__last, VecI64__count, VecI64__has, VecI64__sorted, VecI64__reversed, VecI64__map, VecI64__filter, VecI64__any, VecI64__all, Floats__sum, Floats__min, Floats__max, Floats__mean, Floats__sorted, Floats__median, Floats__last, Floats__map, VecF64__sum, VecF64__min, VecF64__max, VecF64__mean, VecF64__sorted, VecF64__median, VecF64__last, VecF64__map, Bools__count, StrList__last, StrList__first, StrList__has, StrList__count, StrList__map, StrList__filter, StrList__any, StrList__all, StrList__trimmed, StrList__set, StrList__reversed, StrList__sorted, Strs__list, Strs__counts, Strs__has, Strs__sorted, Strs__join, Bytes__map, Bytes__filter, Bytes__any, Bytes__all, Bytes__count, Bytes__repeat, Bytes__take, Bytes__runs, Bytes__before, Bytes__after, Bytes__letters, StrMapI64__most_first, StrMapF64__most_first, StrSet__len, StrGroups__len, grid_of, Grid__draw, Grid__sum, int, float, ints, units, money};
use std::url::{Url, parse_url};
use std::regex::{RegexProg, re_compile, regex_match, regex_findall};

pub fn stdin() -> tensor<u8>[0] {
  read_all_stdin()
}

pub fn lines() -> StrList {
  let s = read_all_stdin()
  split_lines(s.as_flat())
}

pub fn stdin_lines() -> StrList {
  lines()
}

pub fn nonempty_lines() -> StrList {
  let s = read_all_stdin()
  let a = s.as_flat()
  let mut out = sl_new()
  let mut at: usize = 0
  while at < a.len {
    let l = next_line(a, &mut at)
    if l.len > 0 { sl_push(&mut out, l.as_flat()) }
  }
  out
}

pub fn trimmed_lines() -> StrList {
  let s = read_all_stdin()
  let a = s.as_flat()
  let mut out = sl_new()
  let mut at: usize = 0
  while at < a.len {
    let raw = next_line(a, &mut at)
    let l = trim_bytes(raw.as_flat())
    if l.len > 0 { sl_push(&mut out, l.as_flat()) }
  }
  out
}

pub fn stdin_ints() -> VecI64 {
  let s = read_all_stdin()
  parse_ints(s.as_flat())
}

pub fn stdin_floats() -> VecF64 {
  let s = read_all_stdin()
  let mut out = vf_new()
  for w in split_words(s.as_flat()) { vf_push(&mut out, float(w)) }
  out
}

pub fn words(s: &[u8]) -> StrList {
  split_words(s)
}

pub fn fields(s: &[u8], sep: char) -> StrList {
  split_fields(s, sep)
}

pub fn int_base(s: &[u8], base: i64) -> i64 {
  __phase_std_base_ok(base)
  let digits = trim_bytes(s)
  let from: usize = if digits.len > 0 && (digits[0] == '-' || digits[0] == '+') { 1 } else { 0 }
  let mut ok = digits.len > from
  let mut v = 0
  for i in from..digits.len {
    let d = hex_val(digits[i])
    ok = ok && d >= 0 && d < base && v <= (9223372036854775807 - d) / base
    if ok { v = v * base + d }
  }
  if !ok { __phase_std_stop("'{s}' is not a number in base {base}") }
  if digits[0] == '-' { -v } else { v }
}

fn __phase_std_base_ok(base: i64) {
  if base < 2 || base > 16 { __phase_std_stop("base {base} is not between 2 and 16") }
}

// A count such as -1 arrives here as a huge one. Python's `s[:-1]` means something else again, so
// it stops and says so.
fn __phase_std_not_minus(n: usize) {
  if (n as i64) < 0 { __phase_std_stop("{n as i64} is not a place in a text or list, they count from 0") }
}

pub fn trim(s: &[u8]) -> tensor<u8>[0] {
  trim_bytes(s)
}

pub fn sub(s: &[u8], lo: usize, hi: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(lo)
  __phase_std_not_minus(hi)
  slice_copy(s, lo, hi)
}

pub fn head(s: &[u8], to: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(to)
  slice_copy(s, 0, to)
}

pub fn tail(s: &[u8], from: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(from)
  slice_copy(s, from, s.len)
}

pub fn filter_in(s: &[u8], allowed: str) -> tensor<u8>[0] {
  filter_bytes_in(s, allowed)
}

pub fn lower(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_text_lower(s)
}

pub fn upper(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_text_upper(s)
}

pub fn alnum_lower(s: &[u8]) -> tensor<u8>[0] {
  to_alnum_lower(s)
}

pub fn alnum_words(s: &[u8]) -> StrList {
  extract_alnum_words(s)
}

pub fn rev(s: &[u8]) -> tensor<u8>[0] {
  __phase_std_text_reverse(s)
}

pub fn sorted_chars(s: &[u8]) -> tensor<u8>[0] {
  let mut count: usize = 0
  for j in 0..s.len {
    if s[j] < 128 || s[j] >= 192 { count += 1 }
  }
  let mut values = tensor<i64>[count](0)
  let mut used: usize = 0
  let mut i: usize = 0
  while i < s.len {
    let cp = __phase_std_text_next(s, &mut i)
    if cp < 0 { return tensor<u8>[0](0) }
    values[used] = cp
    used += 1
  }
  __phase_std_vi_sort(values.as_flat_mut())
  let mut out = tensor<u8>[s.len](0)
  let mut pos: usize = 0
  for j in 0..used {
    let cp = values[j]
    let n = __phase_std_text_size(cp)
    __phase_std_text_encode(out.as_flat_mut(), pos, cp, n)
    pos += n
  }
  out
}

pub fn json(s: &[u8]) -> JsonKV {
  json_parse(s)
}

pub fn hex(s: &[u8]) -> tensor<u8>[0] {
  format_hex(s)
}

pub fn ascii_vis(s: &[u8]) -> tensor<u8>[0] {
  ascii_preview(s)
}

pub fn join(xs: &StrList, sep: str) -> tensor<u8>[0] {
  sl_join(xs, sep)
}

pub fn sort(xs: &mut VecI64) {
  vi_sort(xs)
}

pub fn counts(xs: &StrList) -> StrMapI64 {
  count_freqs(xs)
}

pub fn set() -> StrSet {
  ss_new()
}

pub fn map() -> StrMapI64 {
  sm_new()
}

pub fn fmap() -> StrMapF64 {
  fm_new()
}

pub fn tmap() -> StrMapStr {
  tm_new()
}

pub fn groups() -> StrGroups {
  sg_new()
}

pub fn list() -> StrList {
  sl_new()
}

pub fn vec() -> VecI64 {
  vi_new()
}

pub fn fvec() -> VecF64 {
  vf_new()
}

pub fn buf() -> StrBuf {
  sb_new()
}

pub fn grid(rows: usize, cols: usize) -> Grid {
  grid_new(rows, cols)
}

pub fn get(xs: &StrList, i: usize) -> tensor<u8>[0] {
  sl_get(xs, i)
}

pub fn get_trim(xs: &StrList, i: usize) -> tensor<u8>[0] {
  let s = sl_get(xs, i)
  trim_bytes(s.as_flat())
}

pub fn get_int(xs: &StrList, i: usize) -> i64 {
  let s = sl_get(xs, i)
  parse_int(s.as_flat())
}

pub fn get_float(xs: &StrList, i: usize) -> f64 {
  let s = sl_get(xs, i)
  parse_float(s.as_flat())
}

pub fn get_eq(xs: &StrList, i: usize, lit: str) -> bool {
  let s = sl_get(xs, i)
  eq_lit(s.as_flat(), lit)
}

pub fn get_words(xs: &StrList, i: usize) -> StrList {
  let s = sl_get(xs, i)
  split_words(s.as_flat())
}

pub fn get_fields(xs: &StrList, i: usize, sep: char) -> StrList {
  let s = sl_get(xs, i)
  split_fields(s.as_flat(), sep)
}

pub fn get_ints(xs: &StrList, i: usize) -> VecI64 {
  let s = sl_get(xs, i)
  parse_ints(s.as_flat())
}

pub fn eq(a: &[u8], b: &[u8]) -> bool {
  bytes_eq(a, b)
}

pub fn eq_s(a: &[u8], lit: str) -> bool {
  eq_lit(a, lit)
}

pub fn starts(a: &[u8], lit: str) -> bool {
  starts_with_lit(a, lit)
}

pub fn to_base(n: i64, base: i64) -> tensor<u8>[0] {
  __phase_std_base_ok(base)
  format_base(n, base)
}

pub fn bsearch(xs: &VecI64, q: i64) -> i64 {
  vi_bsearch(xs, q)
}

pub fn repeat(ch: char, n: usize) -> tensor<u8>[0] {
  repeat_char(ch, n)
}

pub fn head_field(s: &[u8], sep: char) -> tensor<u8>[0] {
  first_field(s, sep)
}

pub fn dot_pos(s: &[u8]) -> i64 {
  last_dot(s)
}

pub fn add_map(m: &mut StrMapI64, k: &[u8], d: i64) -> i64 {
  sm_add(m, k, d)
}

pub fn add_set(s: &mut StrSet, k: &[u8]) -> bool {
  ss_add(s, k)
}

pub fn add_group(g: &mut StrGroups, k: &[u8], v: &[u8]) {
  sg_add(g, k, v)
}

pub fn push_str(xs: &mut StrList, s: &[u8]) {
  sl_push(xs, s)
}

pub fn push_buf(b: &mut StrBuf, s: &[u8]) {
  sb_push_bytes(b, s)
}

pub fn say(s: &[u8]) {
  let _ = write_stdout_bytes(s)
}

pub fn sayln(s: &[u8]) {
  println("{s}")
}

pub fn args() -> StrList {
  cli_args()
}

pub fn lines_of(s: &[u8]) -> StrList {
  split_lines(s)
}

pub fn has_set(s: &StrSet, k: &[u8]) -> bool {
  ss_has(s, k)
}

pub fn sort_keys(m: &mut StrMapI64) {
  sm_sort_keys(m)
}

pub fn find_s(s: &[u8], needle: str) -> i64 {
  find_str(s, needle)
}

pub fn find_b(s: &[u8], ch: char, from: usize) -> i64 {
  find_byte_from(s, ch as u8, from)
}

pub fn to_hex(s: &[u8]) -> tensor<u8>[0] {
  hex_encode(s)
}

pub fn from_hex(s: &[u8]) -> tensor<u8>[0] {
  hex_decode(s)
}

pub fn to_b64(s: &[u8]) -> tensor<u8>[0] {
  base64_encode(s)
}

pub fn join_ints(xs: &VecI64, sep: str) -> tensor<u8>[0] {
  vi_join(xs, sep)
}

pub fn heap() -> MinHeap {
  heap_new()
}

pub fn deque(max_cap: usize) -> DequeI64 {
  dq_new(max_cap)
}

pub fn omap() -> OrderedMapI64 {
  omap_new()
}

pub fn nums(s: &[u8]) -> tensor<i64>[0] {
  parse_nums(s)
}

pub fn stdin_nums() -> tensor<i64>[0] {
  let s = read_all_stdin()
  parse_nums(s.as_flat())
}

pub fn split_nums(s: &[u8], sep: char) -> tensor<i64>[0] {
  split_nums_bytes(s, sep)
}

pub fn or_str(s: &[u8], fallback: str) -> tensor<u8>[0] {
  str_or_default(s, fallback)
}

pub fn inc_map(m: &mut StrMapI64, k: &[u8], d: i64) {
  let _ = sm_add(m, k, d)
}

pub fn put_set(s: &mut StrSet, k: &[u8]) {
  let _ = ss_add(s, k)
}

pub fn url(s: &[u8]) -> Url {
  parse_url(s)
}

pub fn re_findall(pat: str, s: &[u8]) -> StrList {
  regex_findall(pat, s)
}

pub fn re_match(pat: str, s: &[u8]) -> bool {
  regex_match(pat, s)
}

pub fn vec2(rows: usize) -> Vec2I64 {
  v2_new(rows)
}

pub fn join_arr(xs: &tensor<i64>[0], sep: str) -> tensor<u8>[0] {
  arr_join_ints(xs.as_flat(), sep)
}

pub fn cmp_nums(a: &tensor<i64>[0], b: &tensor<i64>[0]) -> i64 {
  cmp_ints(a.as_flat(), b.as_flat())
}

// --- Pure-Phase Inherent Methods (`Type__method` / `Type__index`) ---

pub fn StrList__take_off(xs: &mut StrList, at: usize) { __phase_std_take_off(xs, at) }
pub fn StrList__len(xs: &StrList) -> usize { xs.n }
pub fn StrList__push(xs: &mut StrList, s: &[u8]) { sl_push(xs, s) }
pub fn StrList__push_str(xs: &mut StrList, s: str) { sl_push_str(xs, s) }
pub fn StrList__get(xs: &StrList, i: usize) -> tensor<u8>[0] { sl_get(xs, i) }
pub fn StrList__join(xs: &StrList, sep: str) -> tensor<u8>[0] { sl_join(xs, sep) }
pub fn StrList__contains(xs: &StrList, needle: &[u8]) -> bool { sl_contains(xs, needle) }
pub fn StrList__flag_str(xs: &StrList, name: str, fallback: str) -> tensor<u8>[0] { flag_str(xs, name, fallback) }
pub fn StrList__flag_int(xs: &StrList, name: str, fallback: i64) -> i64 { flag_int(xs, name, fallback) }
pub fn StrList__flag_bool(xs: &StrList, name: str) -> bool { flag_bool(xs, name) }
pub fn StrList__from(xs: &StrList, start: usize) -> StrList {
  __phase_std_not_minus(start)
  let mut out = sl_new()
  let mut i = start
  while i < xs.n {
    let item = sl_get(xs, i)
    sl_push(&mut out, item.as_flat())
    i += 1
  }
  out
}
pub fn StrList__slice(xs: &StrList, lo: usize, hi: usize) -> StrList {
  __phase_std_not_minus(lo)
  __phase_std_not_minus(hi)
  let end = if hi < xs.n { hi } else { xs.n }
  let mut out = sl_new()
  let mut i = lo
  while i < end {
    let item = sl_get(xs, i)
    sl_push(&mut out, item.as_flat())
    i += 1
  }
  out
}

pub fn VecI64__new() -> VecI64 { vi_new() }
pub fn VecI64__free(v: &mut VecI64) {
  v.n = 0
  v.cap = 0
  v.data = tensor<i64>[0](0)
}
pub fn VecI64__as_slice(v: &VecI64) -> &[i64] { &v.data.as_flat()[0..v.n] }
pub fn VecI64__as_mut_slice(v: &mut VecI64) -> &mut [i64] { &mut v.data.as_flat_mut()[0..v.n] }
pub fn VecI64__len(v: &VecI64) -> usize { v.n }
pub fn VecI64__push(v: &mut VecI64, x: i64) { vi_push(v, x) }
pub fn VecI64__pop(v: &mut VecI64) -> i64 {
  __phase_std_need(v.n, "pop")
  vi_pop(v)
}
pub fn VecI64__get(v: &VecI64, i: usize) -> i64 { vi_get(v, i) }
pub fn VecI64__index(v: &VecI64, i: usize) -> i64 {
  if i >= v.n { __phase_std_stop("there is no number {i as i64}, the list has {v.n}") }
  vi_get(v, i)
}
pub fn VecI64__set(v: &mut VecI64, i: usize, x: i64) {
  if i >= v.n { __phase_std_stop("can't change number {i as i64}, the list has {v.n}") }
  vi_set(v, i, x)
}
pub fn VecI64__take_off(v: &mut VecI64, i: usize) {
  if i >= v.n { __phase_std_stop("can't remove number {i}, the list has {v.n}") }
  for j in i + 1..v.n { vi_set(v, j - 1, vi_get(v, j)) }
  v.n -= 1
}
pub fn VecI64__sort(v: &mut VecI64) { vi_sort(v) }
pub fn VecI64__sort_pairs(a: &mut VecI64, b: &mut VecI64) { vi_sort_pairs(a, b) }
pub fn VecI64__bsearch(v: &VecI64, q: i64) -> i64 { vi_bsearch(v, q) }
pub fn VecI64__join(v: &VecI64, sep: str) -> tensor<u8>[0] { vi_join(v, sep) }

pub fn VecF64__len(v: &VecF64) -> usize { v.n }
pub fn VecF64__push(v: &mut VecF64, x: f64) { vf_push(v, x) }
pub fn VecF64__pop(v: &mut VecF64) -> f64 {
  __phase_std_need(v.n, "pop")
  vf_pop(v)
}
pub fn VecF64__get(v: &VecF64, i: usize) -> f64 { vf_get(v, i) }
pub fn VecF64__index(v: &VecF64, i: usize) -> f64 {
  if i >= v.n { __phase_std_stop("there is no number {i as i64}, the list has {v.n}") }
  vf_get(v, i)
}
pub fn VecF64__set(v: &mut VecF64, i: usize, x: f64) {
  if i >= v.n { __phase_std_stop("can't change number {i as i64}, the list has {v.n}") }
  let mut d = v.data.as_flat_mut()
  d[i] = x
}
pub fn VecF64__take_off(v: &mut VecF64, i: usize) {
  if i >= v.n { __phase_std_stop("can't remove number {i}, the list has {v.n}") }
  let mut all = v.data.as_flat_mut()
  for j in i + 1..v.n { all[j - 1] = all[j] }
  v.n -= 1
}

pub fn StrBuf__len(b: &StrBuf) -> usize { b.n }
pub fn StrBuf__push(b: &mut StrBuf, ch: u8) { sb_push(b, ch) }
pub fn StrBuf__push_ch(b: &mut StrBuf, ch: char) { sb_push_ch(b, ch) }
pub fn StrBuf__push_bytes(b: &mut StrBuf, s: &[u8]) { sb_push_bytes(b, s) }
pub fn StrBuf__push_str(b: &mut StrBuf, s: str) { sb_push_str(b, s) }
pub fn StrBuf__push_int(b: &mut StrBuf, v: i64) { sb_push_int(b, v) }
pub fn StrBuf__pop(b: &mut StrBuf) -> u8 { sb_pop(b) }
pub fn StrBuf__clear(b: &mut StrBuf) { sb_clear(b) }
pub fn StrBuf__bytes(b: &StrBuf) -> tensor<u8>[0] { sb_bytes(b) }

pub fn StrMapI64__len(m: &StrMapI64) -> usize { m.keys.n }
pub fn StrMapI64__has(m: &StrMapI64, k: &[u8]) -> bool { sm_has(m, k) }
pub fn StrMapI64__get(m: &StrMapI64, k: &[u8]) -> i64 { sm_get(m, k) }
pub fn StrMapI64__index(m: &StrMapI64, k: &[u8]) -> i64 { sm_get(m, k) }
pub fn StrMapI64__set(m: &mut StrMapI64, k: &[u8], v: i64) { sm_set(m, k, v) }
pub fn StrMapI64__add(m: &mut StrMapI64, k: &[u8], d: i64) { let _ = sm_add(m, k, d) }
pub fn StrMapI64__key(m: &StrMapI64, i: usize) -> tensor<u8>[0] { sm_key(m, i) }
pub fn StrMapI64__val(m: &StrMapI64, i: usize) -> i64 { sm_val(m, i) }
pub fn StrMapI64__sort_keys(m: &mut StrMapI64) { sm_sort_keys(m) }
pub fn StrMapI64__sort_freq(m: &mut StrMapI64) { sm_sort_freq(m) }

pub fn StrSet__has(s: &StrSet, k: &[u8]) -> bool { ss_has(s, k) }
pub fn StrSet__add(s: &mut StrSet, k: &[u8]) -> bool { ss_add(s, k) }
pub fn StrSet__inter_len(a: &StrSet, b: &StrSet) -> usize { ss_inter_len(a, b) }
pub fn StrSet__diff_len(a: &StrSet, b: &StrSet) -> usize { ss_diff_len(a, b) }

pub fn StrGroups__add(g: &mut StrGroups, k: &[u8], v: &[u8]) { sg_add(g, k, v) }
pub fn StrGroups__key(g: &StrGroups, i: usize) -> tensor<u8>[0] { sg_key(g, i) }
pub fn StrGroups__joined(g: &StrGroups, gid: usize, sep: str) -> tensor<u8>[0] { sg_joined(g, gid, sep) }

pub fn Grid__get(g: &Grid, r: usize, c: usize) -> i64 { grid_get(g, r, c) }
pub fn Grid__set(g: &mut Grid, r: usize, c: usize, v: i64) { grid_set(g, r, c, v) }
pub fn Grid__neighbors(g: &Grid, r: usize, c: usize) -> i64 { grid_neighbors(g, r, c) }

pub fn JsonKV__get(j: &JsonKV, key: str) -> tensor<u8>[0] { json_get(j, key) }
pub fn JsonKV__index(j: &JsonKV, key: str) -> tensor<u8>[0] { json_get(j, key) }
pub fn JsonKV__key(j: &JsonKV, i: usize) -> tensor<u8>[0] { json_key(j, i) }
pub fn JsonKV__val(j: &JsonKV, i: usize) -> tensor<u8>[0] { json_val(j, i) }

pub fn MinHeap__len(h: &MinHeap) -> usize { heap_len(h) }
pub fn MinHeap__push(h: &mut MinHeap, x: i64) { heap_push(h, x) }
pub fn MinHeap__pop(h: &mut MinHeap) -> i64 { heap_pop(h) }

pub fn DequeI64__len(d: &DequeI64) -> usize { dq_len(d) }
pub fn DequeI64__push(d: &mut DequeI64, x: i64) { dq_push(d, x) }
pub fn DequeI64__pop(d: &mut DequeI64) -> i64 { dq_pop(d) }

pub fn OrderedMapI64__len(m: &OrderedMapI64) -> usize { omap_len(m) }
pub fn OrderedMapI64__has(m: &OrderedMapI64, k: i64) -> bool { omap_has(m, k) }
pub fn OrderedMapI64__get(m: &OrderedMapI64, k: i64) -> i64 { omap_get(m, k) }
pub fn OrderedMapI64__index(m: &OrderedMapI64, k: i64) -> i64 { omap_get(m, k) }
pub fn OrderedMapI64__set(m: &mut OrderedMapI64, k: i64, v: i64) { omap_set(m, k, v) }
pub fn OrderedMapI64__move_end(m: &mut OrderedMapI64, k: i64) { omap_move_end(m, k) }
pub fn OrderedMapI64__pop_first(m: &mut OrderedMapI64) -> i64 { omap_pop_first(m) }

pub fn Vec2I64__push(g: &mut Vec2I64, row: usize, v: i64) { v2_push(g, row, v) }
pub fn Vec2I64__row(g: &Vec2I64, row: usize) -> tensor<i64>[0] { v2_row(g, row) }
pub fn Vec2I64__index(g: &Vec2I64, row: usize) -> tensor<i64>[0] { v2_row(g, row) }

pub fn Ints__join(xs: &[i64], sep: str) -> tensor<u8>[0] { arr_join_ints(xs, sep) }
pub fn Ints__cmp(a: &[i64], b: &[i64]) -> i64 { cmp_ints(a, b) }
pub fn Ints__from(xs: &[i64], start: usize) -> tensor<i64>[0] {
  __phase_std_not_minus(start)
  if start >= xs.len { return tensor<i64>[0](0) }
  let n = xs.len - start
  let mut out = tensor<i64>[n](0)
  for i in 0..n {
    out[i] = xs[start + i]
  }
  out
}

pub fn zeros(n: usize) -> tensor<i64>[0] {
  tensor<i64>[n](0)
}

pub fn pairs() -> PairsI64 {
  pi_new()
}

pub fn split_once(s: &[u8], sep: str) -> StrList {
  split_once_bytes(s, sep)
}

pub fn set_of(xs: &StrList) -> StrSet {
  ss_from_list(xs)
}

pub fn StrList__pairs(xs: &StrList) -> StrPairs { sl_pairs(xs) }
pub fn StrMapF64__len(m: &StrMapF64) -> usize { m.keys.n }
pub fn StrMapF64__has(m: &StrMapF64, k: &[u8]) -> bool { fm_find(m, k) >= 0 }
pub fn StrMapF64__get(m: &StrMapF64, k: &[u8]) -> f64 { fm_get(m, k) }
pub fn StrMapF64__index(m: &StrMapF64, k: &[u8]) -> f64 { fm_get(m, k) }
pub fn StrMapF64__set(m: &mut StrMapF64, k: &[u8], v: f64) { fm_set(m, k, v) }
pub fn StrMapF64__add(m: &mut StrMapF64, k: &[u8], d: f64) { fm_set(m, k, fm_get(m, k) + d) }
pub fn StrMapF64__key(m: &StrMapF64, i: usize) -> tensor<u8>[0] { sl_get(&m.keys, i) }
pub fn StrMapF64__val(m: &StrMapF64, i: usize) -> f64 { vf_get(&m.vals, i) }
pub fn StrMapStr__len(m: &StrMapStr) -> usize { m.keys.n }
pub fn StrMapStr__has(m: &StrMapStr, k: &[u8]) -> bool { tm_find(m, k) >= 0 }
pub fn StrMapStr__get(m: &StrMapStr, k: &[u8]) -> tensor<u8>[0] { tm_get(m, k) }
pub fn StrMapStr__index(m: &StrMapStr, k: &[u8]) -> tensor<u8>[0] { tm_get(m, k) }
pub fn StrMapStr__set(m: &mut StrMapStr, k: &[u8], v: &[u8]) { tm_set(m, k, v) }
pub fn StrMapStr__key(m: &StrMapStr, i: usize) -> tensor<u8>[0] { sl_get(&m.keys, i) }
pub fn StrMapStr__val(m: &StrMapStr, i: usize) -> tensor<u8>[0] { tm_val(m, i) }
pub fn StrMapI64__slice(m: &StrMapI64, lo: usize, hi: usize) -> StrMapI64 { sm_slice(m, lo, hi) }

pub fn PairsI64__len(p: &PairsI64) -> usize { p.n }
pub fn PairsI64__push(p: &mut PairsI64, x: i64, y: i64) { pi_push(p, x, y) }
pub fn PairsI64__sort(p: &mut PairsI64) { pi_sort(p) }
pub fn PairsI64__index(p: &PairsI64, i: usize) -> (i64, i64) { pi_get(p, i) }
pub fn PairsI64__from(p: &PairsI64, start: usize) -> PairsI64 { pi_from(p, start) }
pub fn PairsI64__slice(p: &PairsI64, lo: usize, hi: usize) -> PairsI64 { pi_slice(p, lo, hi) }

pub fn Bytes__or(s: &[u8], fallback: str) -> tensor<u8>[0] { str_or_default(s, fallback) }
pub fn Bytes__tail(s: &[u8], from: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(from)
  slice_copy(s, from, s.len)
}
pub fn Bytes__from(s: &[u8], from: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(from)
  slice_copy(s, from, s.len)
}
pub fn Bytes__slice(s: &[u8], lo: usize, hi: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(lo)
  __phase_std_not_minus(hi)
  slice_copy(s, lo, hi)
}
pub fn Bytes__head(s: &[u8], to: usize) -> tensor<u8>[0] {
  __phase_std_not_minus(to)
  slice_copy(s, 0, to)
}
pub fn Bytes__lines(s: &[u8]) -> StrList { split_lines(s) }
pub fn Bytes__words(s: &[u8]) -> StrList { split_words(s) }
pub fn Bytes__split(s: &[u8], sep: &[u8]) -> StrList { __phase_std_text_split(s, sep) }
pub fn Bytes__replace(s: &[u8], old: &[u8], new: &[u8]) -> tensor<u8>[0] {
  let parts = __phase_std_text_split(s, old)
  let mut out = sb_new()
  for i in 0..parts.n {
    if i > 0 { sb_push_bytes(&mut out, new) }
    let part = sl_get(&parts, i)
    sb_push_bytes(&mut out, part.as_flat())
  }
  sb_bytes(&out)
}
pub fn Bytes__find(s: &[u8], part: &[u8]) -> i64 { __phase_std_text_find(s, part, 0) }
pub fn Bytes__contains(s: &[u8], part: &[u8]) -> bool { __phase_std_text_find(s, part, 0) >= 0 }
pub fn Bytes__starts_with(s: &[u8], part: &[u8]) -> bool { __phase_std_text_at(s, part, 0) }
pub fn Bytes__ends_with(s: &[u8], part: &[u8]) -> bool {
  part.len <= s.len && __phase_std_text_at(s, part, s.len - part.len)
}
pub fn Bytes__fields(s: &[u8], sep: char) -> StrList { split_fields(s, sep) }
pub fn Bytes__nums(s: &[u8]) -> tensor<i64>[0] { parse_nums(s) }
pub fn Bytes__int(s: &[u8]) -> i64 { int(s) }
pub fn Bytes__trim(s: &[u8]) -> tensor<u8>[0] { trim_bytes(s) }
pub fn Bytes__trim_start(s: &[u8]) -> tensor<u8>[0] { trim_start_bytes(s) }
pub fn Bytes__trim_end(s: &[u8]) -> tensor<u8>[0] { trim_end_ws(s) }
pub fn Bytes__strip_prefix(s: &[u8], pre: &[u8]) -> tensor<u8>[0] { strip_prefix_bytes(s, pre) }
pub fn Bytes__strip_suffix(s: &[u8], suf: &[u8]) -> tensor<u8>[0] { strip_suffix_bytes(s, suf) }
pub fn Bytes__replace_all(s: &[u8], old: &[u8], rep: &[u8]) -> tensor<u8>[0] { replace_all(s, old, rep) }
pub fn Bytes__count_all(s: &[u8], pat: &[u8]) -> i64 { count_matches(s, pat) }
pub fn Bytes__expand_tabs(s: &[u8], n: usize) -> tensor<u8>[0] { expandtabs(s, n) }
pub fn Bytes__zfill(s: &[u8], w: usize) -> tensor<u8>[0] { zfill(s, w) }
pub fn Bytes__pad_right(s: &[u8], w: usize) -> tensor<u8>[0] { pad_right(s, w, b' ') }
pub fn Bytes__digits(s: &[u8]) -> tensor<u8>[0] { keep_digits(s) }
pub fn Bytes__collapse(s: &[u8]) -> tensor<u8>[0] { collapse_spaces(s) }
pub fn Bytes__rev_words(s: &[u8]) -> tensor<u8>[0] { reverse_words(s) }
pub fn Bytes__last_col(s: &[u8], sep: char) -> tensor<u8>[0] { after_last(s, sep as u8) }
pub fn Bytes__word_count(s: &[u8]) -> usize { count_words(s) }
pub fn Bytes__is_palindrome(s: &[u8]) -> bool { is_palindrome(s) }
pub fn Bytes__upper(s: &[u8]) -> tensor<u8>[0] { __phase_std_text_upper(s) }
pub fn Bytes__lower(s: &[u8]) -> tensor<u8>[0] { __phase_std_text_lower(s) }
pub fn Bytes__rev(s: &[u8]) -> tensor<u8>[0] { __phase_std_text_reverse(s) }
