struct Card { name: str, n: i64 }
fn fill(c: &mut Card) {
  let b = tensor<u8>[64](65)
  c.name = bytes_to_str(b.as_flat(), 64)
}
fn main() -> i32 {
  let mut c = Card("x", 1)
  fill(&mut c)
  println("[{c.name}]")
  0
}
