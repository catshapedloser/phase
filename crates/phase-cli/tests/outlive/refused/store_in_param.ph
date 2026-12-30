struct Card { name: str, n: i64 }
fn set(c: &mut Card, b: &[u8]) { c.name = bytes_to_str(b, b.len) }
fn main() -> i32 {
  let mut c = Card("x", 1)
  if true {
    let b = tensor<u8>[64](65)
    set(&mut c, b.as_flat())
  }
  println("[{c.name}]")
  0
}
