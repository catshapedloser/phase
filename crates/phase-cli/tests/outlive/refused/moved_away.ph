fn eat(t: tensor<u8>[64]) -> usize { t.len }
fn main() -> i32 {
  let b = tensor<u8>[64](65)
  let s = bytes_to_str(b.as_flat(), 64)
  let n = eat(b)
  println("[{s}] {n}")
  0
}
