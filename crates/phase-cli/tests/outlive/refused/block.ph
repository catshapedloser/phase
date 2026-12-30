fn main() -> i32 {
  let mut s = "start"
  if true {
    let b = tensor<u8>[64](65)
    s = bytes_to_str(b.as_flat(), 64)
  }
  println("[{s}]")
  0
}
