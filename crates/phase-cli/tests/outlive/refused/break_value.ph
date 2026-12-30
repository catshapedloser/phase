fn first() -> str {
  for i in 0..3 {
    let b = tensor<u8>[64](65)
    if i == 1 { return bytes_to_str(b.as_flat(), 64) }
  }
  "none"
}
fn main() -> i32 {
  let s = first()
  println("[{s}]")
  0
}
