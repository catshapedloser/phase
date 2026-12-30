fn main() -> i32 {
  let mut b = tensor<u8>[64](65)
  let s = b.as_flat()
  let f = |i| s[i] as i64
  b = tensor<u8>[64](66)
  println("{f(1)}")
  0
}
