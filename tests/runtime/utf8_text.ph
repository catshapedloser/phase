// UTF-8 scalars, LF records, strict failures, and signed decimal comparisons.
use std::text::utf8_encode_cp;

fn expect_limit(input: str, valid: bool, expected: i64) -> bool {
  let mut bytes = tensor<u8>[input.len](0)
  for i in 0..input.len { bytes[i] = str_byte(input, i) }
  let mut limit: i64 = 13
  let ok = try_saturating_int(bytes.as_flat(), &mut limit)
  if !valid { return !ok && limit == 13 }
  ok && limit == expected
}

fn bad_utf8(a: u8, b: u8, c: u8, d: u8, n: usize) -> bool {
  let mut bytes = tensor<u8>[5](0)
  bytes[0] = b'z'
  bytes[1] = a
  bytes[2] = b
  bytes[3] = c
  bytes[4] = d
  let s = &bytes.as_flat()[0..n + 1]
  let mut at: usize = 1
  if utf8_next(s, &mut at) != -1 || at != 1 { return false }
  if utf8_len(s) != -1 || utf8_count(s, 122) != -1 { return false }
  let flipped = utf8_reverse(s)
  flipped.len == 0
}

fn roundtrip(cp: i64) -> bool {
  let s = utf8_encode_cp(cp)
  let mut at: usize = 0
  let actual = utf8_next(s.as_flat(), &mut at)
  actual == cp && at == s.len && utf8_next(s.as_flat(), &mut at) == -1
}

fn case_example(raw: str, up: str, down: str) -> bool {
  let mut text = tensor<u8>[raw.len](0)
  for i in 0..raw.len { text[i] = str_byte(raw, i) }
  let u = upper(&text)
  let l = lower(&text)
  eq_s(&u, up) && eq_s(&l, down)
}

fn main() -> i32 {
  if !roundtrip(0) || !roundtrip(127) || !roundtrip(128) || !roundtrip(2047) { return 1 }
  if !roundtrip(2048) || !roundtrip(0xd7ff) || !roundtrip(0xe000) { return 2 }
  if !roundtrip(65535) || !roundtrip(65536) || !roundtrip(0x10ffff) { return 3 }
  if !bad_utf8(0x80, 0, 0, 0, 1) || !bad_utf8(0xc0, 0x80, 0, 0, 2) { return 4 }
  if !bad_utf8(0xe0, 0x9f, 0xbf, 0, 3) || !bad_utf8(0xed, 0xa0, 0x80, 0, 3) { return 5 }
  if !bad_utf8(0xf0, 0x8f, 0xbf, 0xbf, 4) || !bad_utf8(0xf4, 0x90, 0x80, 0x80, 4) { return 6 }
  if !bad_utf8(0xf4, 0x8f, 0xbf, 0, 3) || !bad_utf8(0xe1, 0x80, 0, 0, 3) { return 7 }
  let literal = "éa🍎\r\r\n\nlast"
  let mut bytes = tensor<u8>[literal.len](0)
  for i in 0..literal.len { bytes[i] = str_byte(literal, i) }
  let rows = index_lines(bytes)
  if !rows.valid || rows.n != 3 || rows.width[0] != 3 || rows.width[1] != 0 || rows.width[2] != 4 { return 8 }
  let first = line(&rows, 0)
  let rev = utf8_reverse(first.as_flat())
  if !eq_s(&rev, "🍎aé") || utf8_count(first.as_flat(), 0xe9) != 1 { return 9 }
  let mut late = tensor<u8>[3](0)
  late[0] = b'a'
  late[1] = b'\n'
  late[2] = 255
  let bad = index_lines(late)
  if bad.valid || bad.n != 0 { return 10 }
  if !expect_limit(" +１_٢3 ", true, 123) || !expect_limit("०", true, 0) { return 11 }
  if !expect_limit("9223372036854775808", true, 9223372036854775807) { return 12 }
  if !expect_limit("-9999999999999999999999999", true, -9223372036854775807 - 1) { return 13 }
  if !expect_limit("99999999999999999999999x", false, 0) || !expect_limit("2²", false, 0) { return 14 }
  if !expect_limit("1__2", false, 0) || !expect_limit("+_7", false, 0) || !expect_limit("7_", false, 0) { return 15 }
  if !expect_limit(" ", false, 0) || !expect_limit("4 3", false, 0) { return 16 }
  if !case_example("Straße İﬃ", "STRASSE İFFI", "straße i̇ﬃ") { return 17 }
  if !case_example("ΟΣ ΑΣΑ Σ", "ΟΣ ΑΣΑ Σ", "ος ασα σ") { return 18 }
  if !case_example("AΣ́A AΣ́", "AΣ́A AΣ́", "aσ́a aς́") { return 19 }
  // U+0345 is both cased and case-ignorable. It cannot supply the context alone.
  if !case_example("ͅΣ AΣͅ", "ΙΣ AΣΙ", "ͅσ aςͅ") { return 20 }
  if !case_example("𐐀🍎", "𐐀🍎", "𐐨🍎") { return 21 }
  let order = sorted_chars(&first)
  if !eq_s(&order, "aé🍎") { return 22 }
  let reversed = rev(&first)
  if !eq_s(&reversed, "🍎aé") { return 23 }
  let mut invalid = tensor<u8>[2](0)
  invalid[0] = b'A'
  invalid[1] = 0xe0
  let u = upper(&invalid)
  let l = lower(&invalid)
  let r = rev(&invalid)
  let sorted = sorted_chars(&invalid)
  if u.len != 0 || l.len != 0 || r.len != 0 || sorted.len != 0 { return 24 }
  0
}
