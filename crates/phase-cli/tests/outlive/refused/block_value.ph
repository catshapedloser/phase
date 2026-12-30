fn main() -> i32 {
  let s = {
    let b = tensor<u8>[64](65)
    bytes_to_str(b.as_flat(), 64)
  }
  println("[{s}]")
  0
}
