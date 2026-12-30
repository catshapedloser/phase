fn main() -> i32 {
  let mut b = sb_new()
  sb_push_str(&mut b, "hello")
  let s = bytes_to_str(b.data.as_flat(), 5)
  for i in 0..100 { sb_push_str(&mut b, "more and more") }
  println("[{s}]")
  0
}
