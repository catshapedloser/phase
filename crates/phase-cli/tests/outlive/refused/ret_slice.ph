fn name() -> &[u8] {
  let mut b = tensor<u8>[64](65)
  b.as_flat()
}
fn main() -> i32 {
  let s = name()
  println("{s[3]}")
  0
}
