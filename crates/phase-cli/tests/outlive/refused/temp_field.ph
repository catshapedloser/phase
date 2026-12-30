struct Card { t: tensor<u8>[64] }
fn mk() -> Card { Card(tensor<u8>[64](65)) }
fn main() -> i32 {
  let mut s = "x"
  if true { s = bytes_to_str(mk().t.as_flat(), 64) }
  println("[{s}]")
  0
}
