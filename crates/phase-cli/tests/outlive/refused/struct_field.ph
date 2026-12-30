struct Card { name: str, n: i64 }
fn make() -> Card {
  let b = tensor<u8>[64](65)
  Card(bytes_to_str(b.as_flat(), 64), 3)
}
fn main() -> i32 {
  let c = make()
  println("[{c.name}] {c.n}")
  0
}
