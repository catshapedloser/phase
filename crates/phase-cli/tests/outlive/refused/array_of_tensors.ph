fn main() -> i32 {
  let mut xs = [tensor<u8>[64](1), tensor<u8>[64](2)]
  let s = xs[0].as_flat()
  xs[0] = tensor<u8>[64](3)
  println("{s[1]}")
  0
}
