fn main() -> i32 {
  let mut a = tensor<u8>[64](1)
  let s = a.as_flat()
  if true { let t = a; println("{t[0]}") }
  println("{s[1]}")
  0
}
