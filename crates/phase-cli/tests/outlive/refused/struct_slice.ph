struct Card { name: &[u8], n: i64 }
fn make() -> Card {
  let b = tensor<u8>[64](65)
  Card(b.as_flat(), 3)
}
fn main() -> i32 {
  let c = make()
  println("{c.name[1]} {c.n}")
  0
}
