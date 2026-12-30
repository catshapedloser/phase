fn name() -> str {
  let mut b = tensor<u8>[64](65)
  bytes_to_str(b.as_flat(), 64)
}
fn main() -> i32 {
  let s = name()
  println("[{s}]")
  0
}
