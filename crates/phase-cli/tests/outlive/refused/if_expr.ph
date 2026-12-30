fn main() -> i32 {
  let a = tensor<u8>[64](1)
  let s = if a[0] == 1 { let b = tensor<u8>[64](65); b.as_flat() } else { a.as_flat() }
  println("{s[1]}")
  0
}
