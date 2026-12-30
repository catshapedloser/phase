// prints: 104|104
fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let mut s = b.data.as_flat()
  println("{s[0]}")
  sb_push_str(&mut b, "more and more and more and more and more")
  s = b.data.as_flat()
  println("{s[0]}")
  0
}
