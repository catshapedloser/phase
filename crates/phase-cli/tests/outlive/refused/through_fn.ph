fn view(b: &[u8]) -> str { bytes_to_str(b, b.len) }
fn make() -> str {
  let b = tensor<u8>[64](65)
  view(b.as_flat())
}
fn main() -> i32 {
  let s = make()
  println("[{s}]")
  0
}
