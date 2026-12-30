fn main() -> i32 {
  let n = 2
  let s = match n {
    1 => "one",
    _ => { let b = tensor<u8>[64](65); bytes_to_str(b.as_flat(), 64) }
  }
  println("[{s}]")
  0
}
