fn view(b: tensor<u8>[64]) -> str { bytes_to_str(b.as_flat(), 64) }
fn main() -> i32 {
  let s = view(tensor<u8>[64](65))
  println("[{s}]")
  0
}
