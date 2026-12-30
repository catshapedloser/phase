fn main() -> i32 {
  let mut b = tensor<u8>[64](65)
  let s = b.as_flat()
  b = tensor<u8>[64](66)
  println("{s[1]}")
  0
}
