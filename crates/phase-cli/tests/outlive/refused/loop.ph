fn main() -> i32 {
  let mut s = "start"
  for i in 0..3 {
    println("[{s}]")
    let b = tensor<u8>[64](65)
    s = bytes_to_str(b.as_flat(), 64)
  }
  0
}
