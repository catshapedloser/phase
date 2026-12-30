fn view(b: &[u8]) -> &[u8] { b }
fn make() -> &[u8] {
  let b = tensor<u8>[64](65)
  view(b.as_flat())
}
fn main() -> i32 {
  let s = make()
  println("{s[1]}")
  0
}
