// t68: identifier followed by newline and '(' must NOT be parsed as a call.
pub fn add_pair(a: i64, b: i64) -> i64 {
  a + b
}

pub fn sep_plain(a: i64, b: i64) -> i64 {
  let x = a
  (x + b) * 2
}

pub fn sep_comment(a: i64, b: i64) -> i64 {
  let x = a
  // comment before parenthesized expression
  (x + b) + 1
}

pub fn sep_block_comment(a: i64, b: i64) -> i64 {
  let x = a /*
  multiline comment */ (x + b) + 3
}

pub fn main() -> i64 {
  let r1 = sep_plain(4, 6)
  let r2 = sep_comment(5, 7)
  let r3 = sep_block_comment(2, 3)
  let r4 = add_pair(
    10,
    12
  )
  r1 + r2 + r3 + r4
}
