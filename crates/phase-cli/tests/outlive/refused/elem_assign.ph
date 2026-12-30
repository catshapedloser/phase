struct Pair { a: tensor<u8>[64], b: i64 }
fn main() -> i32 {
  let mut p = Pair(tensor<u8>[64](65), 1)
  let s = bytes_to_str(p.a.as_flat(), 64)
  p.a = tensor<u8>[64](66)
  println("[{s}]")
  0
}
