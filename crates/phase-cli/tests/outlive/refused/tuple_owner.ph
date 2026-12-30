fn mk() -> (tensor<u8>[64], i64) { (tensor<u8>[64](65), 2) }
fn main() -> i32 {
  let mut s = "x"
  if true { let (t, n) = mk(); s = bytes_to_str(t.as_flat(), 64) }
  println("[{s}]")
  0
}
