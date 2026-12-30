// prints: 65 1
struct Keep { t: tensor<u8>[8], n: i64 }
fn main() -> i32 {
  let b = tensor<u8>[8](65)
  let s = b.as_flat()
  let k = Keep(b, 1)
  println("{s[1]} {k.n}")
  0
}
