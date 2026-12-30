fn make() -> (str, i64) {
  let b = tensor<u8>[64](65)
  (bytes_to_str(b.as_flat(), 64), 3)
}
fn main() -> i32 {
  let (s, n) = make()
  println("[{s}] {n}")
  0
}
