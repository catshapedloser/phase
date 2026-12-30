fn main() -> i32 {
  let z = tensor<u8>[4](66)
  let mut s = z.as_flat()
  if true {
    let b = tensor<u8>[64](65)
    s = b.as_flat()
  }
  println("{s[2]}")
  0
}
