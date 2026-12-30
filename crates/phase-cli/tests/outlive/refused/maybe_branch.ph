fn eat(t: tensor<u8>[64]) -> usize { t.len }
fn main() -> i32 {
  let b = tensor<u8>[64](65)
  let s = b.as_flat()
  if s[0] == 65 { let n = eat(b); println("{n}") } else { println("no") }
  println("{s[1]}")
  0
}
