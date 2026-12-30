fn main() -> i32 {
  let mut b = tensor<u8>[64](65)
  let all = b.as_flat()
  let part = &all[2..9]
  b = tensor<u8>[64](66)
  println("{part[1]}")
  0
}
