fn main() -> i32 {
  let mut names = ["a", "b"]
  for i in 0..2 {
    let b = tensor<u8>[64](65)
    names[i] = bytes_to_str(b.as_flat(), 64)
  }
  println("[{names[0]}]")
  0
}
