fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let s = b.data.as_flat()
  for i in 0..100 { sb_push_str(&mut b, "more and more") }
  println("{s[0]}")
  0
}
