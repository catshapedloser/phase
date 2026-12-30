fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let s = b.data.as_flat()
  let r = &mut b
  for i in 0..99 { sb_push_str(r, "more and more") }
  println("{s[0]}")
  0
}
