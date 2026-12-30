// prints: 1 3
struct Two { a: tensor<u8>[8], b: tensor<u8>[8] }
fn main() -> i32 {
  let mut p = Two(tensor<u8>[8](1), tensor<u8>[8](2))
  let s = p.a.as_flat()
  p.b = tensor<u8>[8](3)
  println("{s[0]} {p.b[0]}")
  0
}
