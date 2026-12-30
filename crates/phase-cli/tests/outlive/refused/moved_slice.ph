fn eat(t: tensor<u8>[64]) -> usize { t.len }
fn main() -> i32 {
  let b = tensor<u8>[64](65)
  let s = b.as_flat()
  let n = eat(b)
  println("{s[1]} {n}")
  0
}
