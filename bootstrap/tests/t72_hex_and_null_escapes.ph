fn main() -> i32 {
  let c1: i64 = '\x41' as i64
  let c2: i64 = '\x0f' as i64
  let c3: i64 = '\x7F' as i64
  let s: str = "\x41\x42\x00\x0a\x2a"
  let b0: i64 = str_byte(s, 0)
  let b1: i64 = str_byte(s, 1)
  let b2: i64 = str_byte(s, 2)
  let b3: i64 = str_byte(s, 3)
  let b4: i64 = str_byte(s, 4)
  if c1 == 65 && c2 == 15 && c3 == 127 && b0 == 65 && b1 == 66 && b2 == 0 && b3 == 10 && b4 == 42 {
    return 72
  }
  1
}
