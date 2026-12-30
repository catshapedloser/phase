fn main() -> i32 {
  let z = tensor<u8>[64](1)
  let mut s = z.as_flat()
  let mut i = 0
  let mut sum = 0
  while i < 3 {
    let b = tensor<u8>[64](65)
    if i > 0 { sum += s[0] as i64 }
    s = b.as_flat()
    i += 1
  }
  println("{sum}")
  0
}
