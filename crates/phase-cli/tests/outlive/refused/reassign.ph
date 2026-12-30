fn main() -> i32 {
  let mut b = tensor<u8>[64](65)
  let s = bytes_to_str(b.as_flat(), 64)
  b = tensor<u8>[64](66)
  println("[{s}]")
  0
}
